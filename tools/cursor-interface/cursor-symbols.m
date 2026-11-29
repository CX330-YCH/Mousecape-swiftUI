// Standalone, read-only cursor-symbol survey. No WindowServer/private function calls.
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/sysctl.h>
#include <stdint.h>
#include <string.h>

static const NSUInteger maxFunctions = 192, maxFunctionBytes = 16384;
static NSString *hex(uint64_t n) { return [NSString stringWithFormat:@"0x%llx", (unsigned long long)n]; }
static NSData *readMemory(uint64_t address, size_t size) {
    if (!address || !size || size > 64 * 1024 * 1024 || address > UINT64_MAX - size) return nil;
    NSMutableData *bytes = [NSMutableData dataWithLength:size];
    mach_vm_size_t copied = 0;
    return mach_vm_read_overwrite(mach_task_self(), address, size,
        (mach_vm_address_t)bytes.mutableBytes, &copied) == KERN_SUCCESS && copied == size ? bytes : nil;
}
static NSString *systemString(const char *name) {
    char value[512] = {0}; size_t size = sizeof value;
    return sysctlbyname(name, value, &size, NULL, 0) == 0 ? @(value) : @"unknown";
}
static NSNumber *translatedProcess(void) {
    int translated = 0; size_t size = sizeof translated;
    return sysctlbyname("sysctl.proc_translated", &translated, &size, NULL, 0) == 0 && translated != 0 ? @YES : @NO;
}
static NSString *sha256(NSData *data) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *s = [NSMutableString new];
    for (NSUInteger i = 0; i < sizeof digest; i++) [s appendFormat:@"%02x", digest[i]];
    return s;
}
static BOOL uleb(const uint8_t *bytes, size_t end, size_t *offset, uint64_t *value) {
    uint64_t result = 0;
    for (unsigned shift = 0; shift < 64 && *offset < end; shift += 7) {
        uint8_t b = bytes[(*offset)++];
        if (shift == 63 && (b & 0xfe)) return NO;
        result |= (uint64_t)(b & 127) << shift;
        if (!(b & 128)) { *value = result; return YES; }
    }
    return NO;
}
static NSString *cstring(const uint8_t *bytes, size_t size, size_t offset, size_t *next) {
    if (offset >= size) return nil;
    const uint8_t *end = memchr(bytes + offset, 0, MIN(size - offset, (size_t)4097));
    if (!end) return nil;
    if (next) *next = (size_t)(end - bytes) + 1;
    return [[NSString alloc] initWithBytes:bytes + offset length:(size_t)(end - bytes - offset)
                                 encoding:NSUTF8StringEncoding];
}
static NSString *cName(NSString *name) { return [name hasPrefix:@"_"] ? [name substringFromIndex:1] : name; }
static BOOL relevant(NSString *name) {
    NSString *lower = name.lowercaseString;
    return [lower containsString:@"cursor"] || [lower containsString:@"connectionport"] ||
           [lower containsString:@"mainconnectionid"] || [lower containsString:@"mach_msg"];
}
static BOOL priority(NSString *name) {
    NSString *lower = name.lowercaseString;
    return [lower containsString:@"registercursor"] || [lower containsString:@"cursorimages"] ||
           [lower containsString:@"connectionport"] || [lower containsString:@"copyregisteredcursor"];
}
static NSDictionary *describe(uint64_t address) {
    Dl_info info = {0};
    NSMutableDictionary *d = [@{@"address": hex(address)} mutableCopy];
    if (dladdr((void *)(uintptr_t)address, &info)) {
        if (info.dli_fname) d[@"image"] = @(info.dli_fname);
        if (info.dli_fbase) d[@"imageOffset"] = hex(address - (uintptr_t)info.dli_fbase);
        if (info.dli_sname) d[@"nearestSymbol"] = @(info.dli_sname);
        if (info.dli_saddr) d[@"symbolDelta"] = hex(address - (uintptr_t)info.dli_saddr);
    }
    return d;
}

@interface SurveyImage : NSObject
@property NSString *path;
@property NSString *uuid;
@property uint64_t base, linkBase, linkSize;
@property intptr_t slide;
@property void *handle;
@property NSMutableArray<NSArray<NSNumber *> *> *executableRanges;
@property NSMutableArray<NSNumber *> *starts;
@property NSMutableArray<NSDictionary *> *symbols;
@property NSMutableArray<NSString *> *warnings;
@end
@implementation SurveyImage
@end

static uint64_t executableEnd(SurveyImage *image, uint64_t address) {
    for (NSArray *range in image.executableRanges)
        if (address >= [range[0] unsignedLongLongValue] && address < [range[1] unsignedLongLongValue])
            return [range[1] unsignedLongLongValue];
    return 0;
}
static SurveyImage *imageForAddress(NSArray<SurveyImage *> *images, uint64_t address) {
    for (SurveyImage *image in images) if (executableEnd(image, address)) return image;
    return nil;
}
static NSData *linkData(SurveyImage *image, uint64_t offset, uint64_t size, uint64_t fileOffset) {
    if (!image.linkBase || offset < fileOffset || offset - fileOffset > image.linkSize ||
        size > image.linkSize - (offset - fileOffset)) return nil;
    return readMemory(image.linkBase + offset - fileOffset, (size_t)size);
}
static void addSymbol(SurveyImage *image, NSString *rawName, uint64_t address,
                      NSString *source, NSDictionary *extra) {
    if (!rawName || !relevant(rawName) || image.symbols.count >= 20000) return;
    NSMutableDictionary *symbol = [@{@"name": cName(rawName), @"machOName": rawName,
                                     @"source": source} mutableCopy];
    if (address) {
        [symbol addEntriesFromDictionary:describe(address)];
        symbol[@"executable"] = @(executableEnd(image, address) != 0);
    }
    if (extra) [symbol addEntriesFromDictionary:extra];
    [image.symbols addObject:symbol];
}

// Export trie offsets are relative to the trie, and regular values to the image header.
static void surveyExports(SurveyImage *image, NSData *data) {
    const uint8_t *bytes = data.bytes; size_t size = data.length;
    NSMutableArray *stack = [NSMutableArray arrayWithObject:@{@"offset": @0, @"prefix": @"", @"depth": @0, @"ancestors": [NSSet set]}];
    NSUInteger nodes = 0; BOOL malformed = NO;
    while (stack.count && nodes++ < 500000) {
        NSDictionary *item = stack.lastObject; [stack removeLastObject];
        size_t offset = [item[@"offset"] unsignedLongLongValue];
        NSUInteger depth = [item[@"depth"] unsignedIntegerValue];
        NSString *prefix = item[@"prefix"];
        if (offset >= size || depth > 128 || prefix.length > 4096) { malformed = YES; continue; }
        NSSet *ancestors = item[@"ancestors"];
        if ([ancestors containsObject:@(offset)]) { malformed = YES; continue; }
        ancestors = [ancestors setByAddingObject:@(offset)];
        uint64_t terminalSize = 0;
        if (!uleb(bytes, size, &offset, &terminalSize) || terminalSize > size - offset) { malformed = YES; continue; }
        size_t terminalEnd = offset + (size_t)terminalSize;
        if (terminalSize && relevant(prefix)) {
            uint64_t flags = 0, value = 0;
            if (!uleb(bytes, terminalEnd, &offset, &flags)) { malformed = YES; continue; }
            NSMutableDictionary *extra = [@{@"exportFlags": hex(flags)} mutableCopy];
            uint64_t address = 0;
            if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
                if (!uleb(bytes, terminalEnd, &offset, &value)) { malformed = YES; continue; }
                extra[@"reexportOrdinal"] = @(value);
                NSString *imported = cstring(bytes, terminalEnd, offset, NULL);
                if (!imported) { malformed = YES; continue; }
                extra[@"reexportName"] = imported;
            } else {
                if (!uleb(bytes, terminalEnd, &offset, &value)) { malformed = YES; continue; }
                unsigned kind = flags & EXPORT_SYMBOL_FLAGS_KIND_MASK;
                if (kind == EXPORT_SYMBOL_FLAGS_KIND_REGULAR && value <= UINT64_MAX - image.base)
                    address = image.base + value;
                else if (kind == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE) address = value;
                else extra[@"nonCodeExportValue"] = hex(value);
                if (flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) {
                    uint64_t resolver = 0;
                    if (!uleb(bytes, terminalEnd, &offset, &resolver)) { malformed = YES; continue; }
                    extra[@"resolverImageOffset"] = hex(resolver);
                }
            }
            addSymbol(image, prefix, address, @"export-trie", extra);
        }
        offset = terminalEnd;
        if (offset >= size) { malformed = YES; continue; }
        uint8_t children = bytes[offset++];
        for (unsigned i = 0; i < children; i++) {
            NSString *edge = cstring(bytes, size, offset, &offset);
            uint64_t child = 0;
            if (!edge.length || !uleb(bytes, size, &offset, &child) || child >= size) { malformed = YES; break; }
            [stack addObject:@{@"offset": @(child), @"prefix": [prefix stringByAppendingString:edge],
                              @"depth": @(depth + 1), @"ancestors": ancestors}];
        }
    }
    if (malformed || stack.count) [image.warnings addObject:@"Export trie had malformed, cyclic or capped nodes; enumeration may be incomplete."];
}
static SurveyImage *surveyImage(uint32_t index, void *handle) {
    const struct mach_header *loadedHeader = _dyld_get_image_header(index);
    SurveyImage *image = [SurveyImage new];
    image.path = @(_dyld_get_image_name(index)); image.base = (uintptr_t)loadedHeader;
    image.slide = _dyld_get_image_vmaddr_slide(index); image.handle = handle; image.uuid = @"unknown";
    image.executableRanges = [NSMutableArray new]; image.starts = [NSMutableArray new];
    image.symbols = [NSMutableArray new]; image.warnings = [NSMutableArray new];
    NSData *headerBytes = readMemory(image.base, sizeof(struct mach_header_64));
    struct mach_header_64 header = {0}; if (headerBytes) memcpy(&header, headerBytes.bytes, sizeof header);
    if (header.magic != MH_MAGIC_64 || header.sizeofcmds > 8 * 1024 * 1024 || header.ncmds > 65536) {
        [image.warnings addObject:@"Unreadable or unsupported Mach-O header."]; return image;
    }
    NSData *commands = readMemory(image.base + sizeof header, header.sizeofcmds);
    if (!commands) { [image.warnings addObject:@"Could not read Mach-O load commands."]; return image; }
    struct symtab_command symtab = {0};
    uint64_t linkFileOffset = 0, exportsOffset = 0, exportsSize = 0, startsOffset = 0, startsSize = 0;
    size_t offset = 0;
    for (uint32_t i = 0; i < header.ncmds; i++) {
        if (offset > commands.length || commands.length - offset < sizeof(struct load_command)) {
            [image.warnings addObject:@"Truncated load command."]; break;
        }
        const struct load_command *lc = (const void *)((const uint8_t *)commands.bytes + offset);
        if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > commands.length - offset) {
            [image.warnings addObject:@"Invalid load command size."]; break;
        }
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *segment = (const void *)lc;
            uint64_t start = segment->vmaddr + image.slide;
            if (segment->vmsize <= UINT64_MAX - start && (segment->initprot & VM_PROT_EXECUTE))
                [image.executableRanges addObject:@[@(start), @(start + segment->vmsize)]];
            if (!strncmp(segment->segname, "__LINKEDIT", 16)) {
                image.linkBase = start; image.linkSize = segment->vmsize; linkFileOffset = segment->fileoff;
            }
        } else if (lc->cmd == LC_SYMTAB && lc->cmdsize >= sizeof symtab) memcpy(&symtab, lc, sizeof symtab);
        else if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command))
            image.uuid = [[NSUUID alloc] initWithUUIDBytes:((const struct uuid_command *)lc)->uuid].UUIDString;
        else if ((lc->cmd == LC_DYLD_INFO || lc->cmd == LC_DYLD_INFO_ONLY) && lc->cmdsize >= sizeof(struct dyld_info_command)) {
            const struct dyld_info_command *info = (const void *)lc;
            if (!exportsSize) { exportsOffset = info->export_off; exportsSize = info->export_size; }
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
            const struct linkedit_data_command *data = (const void *)lc;
            exportsOffset = data->dataoff; exportsSize = data->datasize;
        } else if (lc->cmd == LC_FUNCTION_STARTS && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
            const struct linkedit_data_command *data = (const void *)lc;
            startsOffset = data->dataoff; startsSize = data->datasize;
        }
        offset += lc->cmdsize;
    }
    NSData *startData = startsSize ? linkData(image, startsOffset, startsSize, linkFileOffset) : nil;
    if (startData) {
        size_t p = 0; uint64_t address = image.base, delta = 0;
        while (p < startData.length && image.starts.count < 2000000) {
            if (!uleb(startData.bytes, startData.length, &p, &delta) || !delta) break;
            if (delta > UINT64_MAX - address) { [image.warnings addObject:@"Function starts overflow."]; break; }
            address += delta;
            if (executableEnd(image, address)) [image.starts addObject:@(address)];
        }
    } else [image.warnings addObject:@"LC_FUNCTION_STARTS unavailable; code windows may not be exact functions."];
    if (symtab.nsyms && symtab.nsyms <= 2000000) {
        NSData *table = linkData(image, symtab.symoff, (uint64_t)symtab.nsyms * sizeof(struct nlist_64), linkFileOffset);
        NSData *strings = linkData(image, symtab.stroff, symtab.strsize, linkFileOffset);
        if (table && strings) {
            for (uint32_t i = 0; i < symtab.nsyms; i++) {
                struct nlist_64 item; memcpy(&item, (const uint8_t *)table.bytes + i * sizeof item, sizeof item);
                if (item.n_type & N_STAB) continue;
                NSString *name = cstring(strings.bytes, strings.length, item.n_un.n_strx, NULL);
                uint8_t kind = item.n_type & N_TYPE;
                uint64_t address = kind == N_SECT ? item.n_value + image.slide : kind == N_ABS ? item.n_value : 0;
                addSymbol(image, name, address, @"symbol-table",
                          @{@"nType": @(item.n_type), @"section": @(item.n_sect), @"defined": @(kind == N_SECT || kind == N_ABS)});
            }
        } else [image.warnings addObject:@"Symbol table/string table unavailable or above 64 MiB read limit; export and dlsym results remain usable."];
    } else [image.warnings addObject:@"No readable per-image symbol table; stripped/local symbols may be absent."];
    NSData *exports = exportsSize ? linkData(image, exportsOffset, exportsSize, linkFileOffset) : nil;
    if (exports) surveyExports(image, exports);
    else [image.warnings addObject:@"Export trie unavailable; symbol-table and dlsym results remain usable."];
    return image;
}

static uint64_t directBranch(uint64_t pc, uint32_t word) {
    int64_t displacement = word & 0x03ffffff;
    if (displacement & 0x02000000) displacement -= 0x04000000;
    return pc + displacement * 4;
}
static NSArray *dumpCode(NSArray<SurveyImage *> *images, NSArray *probes, NSString *output, NSError **error) {
    NSMutableArray *queue = [NSMutableArray new], *functions = [NSMutableArray new];
    NSMutableSet *visited = [NSMutableSet new];
    for (NSDictionary *probe in probes) if ([probe[@"found"] boolValue] && priority(probe[@"requestedSymbol"])) {
        uint64_t address = strtoull([probe[@"address"] UTF8String], NULL, 16);
        if (imageForAddress(images, address)) [queue addObject:@{@"address": @(address), @"depth": @0}];
    }
    for (unsigned pass = 0; pass < 2; pass++) for (SurveyImage *image in images)
        for (NSDictionary *symbol in image.symbols)
            if ([symbol[@"executable"] boolValue] && priority(symbol[@"name"]) == (pass == 0))
                [queue addObject:@{@"address": @(strtoull([symbol[@"address"] UTF8String], NULL, 16)), @"depth": @0}];
    NSMutableString *listing = [NSMutableString stringWithString:@"Read-only instruction windows. Branch targets are clues, not verified IPC signatures.\n\n"];
    NSString *codeDirectory = [output stringByAppendingPathComponent:@"code"];
    if (![[NSFileManager defaultManager] createDirectoryAtPath:codeDirectory withIntermediateDirectories:YES attributes:nil error:error]) return nil;
    NSUInteger head = 0;
    while (head < queue.count && functions.count < maxFunctions) {
        NSDictionary *next = queue[head++]; uint64_t address = [next[@"address"] unsignedLongLongValue];
        NSUInteger depth = [next[@"depth"] unsignedIntegerValue];
        if ([visited containsObject:@(address)]) continue; [visited addObject:@(address)];
        SurveyImage *image = imageForAddress(images, address); if (!image) continue;
        uint64_t segmentEnd = executableEnd(image, address), end = MIN(segmentEnd, address + 1024);
        NSUInteger lo = 0, hi = image.starts.count;
        while (lo < hi) { NSUInteger mid = lo + (hi - lo) / 2;
            if (image.starts[mid].unsignedLongLongValue < address) lo = mid + 1; else hi = mid;
        }
        BOOL exact = lo + 1 < image.starts.count && image.starts[lo].unsignedLongLongValue == address;
        if (exact) end = MIN(segmentEnd, image.starts[lo + 1].unsignedLongLongValue);
        BOOL capped = end - address > maxFunctionBytes;
        end = MIN(end, address + maxFunctionBytes);
        NSData *bytes = readMemory(address, (size_t)(end - address)); if (!bytes) continue;
        NSString *relative = [NSString stringWithFormat:@"code/%03lu.bin", (unsigned long)functions.count];
        if (![bytes writeToFile:[output stringByAppendingPathComponent:relative] options:NSDataWritingAtomic error:error]) return nil;
        NSMutableDictionary *function = [describe(address) mutableCopy]; NSMutableArray *calls = [NSMutableArray new];
        function[@"file"] = relative; function[@"byteCount"] = @(bytes.length); function[@"sha256"] = sha256(bytes);
        function[@"depth"] = @(depth); function[@"capped"] = @(capped);
        function[@"boundary"] = exact ? @"LC_FUNCTION_STARTS" : @"bounded-window-not-a-proven-function";
        [listing appendFormat:@"%@ %@ boundary=%@ bytes=%lu\n", relative, function, function[@"boundary"], (unsigned long)bytes.length];
#if defined(__arm64__)
        for (size_t offset = 0; offset + 4 <= bytes.length; offset += 4) {
            uint32_t word; memcpy(&word, (const uint8_t *)bytes.bytes + offset, 4);
            NSMutableString *annotation = [NSMutableString new];
            BOOL bl = (word & 0xfc000000) == 0x94000000, b = (word & 0xfc000000) == 0x14000000;
            if (bl || b) {
                uint64_t target = directBranch(address + offset, word);
                if (bl || target < address || target >= end) {
                    NSMutableDictionary *call = [describe(target) mutableCopy];
                    call[@"siteOffset"] = hex(offset); call[@"kind"] = bl ? @"BL" : @"B";
                    [calls addObject:call]; [annotation appendFormat:@" %@ -> %@", call[@"kind"], call];
                    if (depth < 2 && queue.count < 4096 && imageForAddress(images, target))
                        [queue insertObject:@{@"address": @(target), @"depth": @(depth + 1)} atIndex:head];
                }
            }
            if ((word & 0x1f000000) == 0x11000000) {
                uint32_t immediate = (word >> 10) & 4095; if (word & (1u << 22)) immediate <<= 12;
                if (immediate >= 23 && immediate <= 25) [annotation appendString:@" [23/24/25 immediate; data flow unverified]"];
            }
            [listing appendFormat:@"  +%04zx %@ %08x%@\n", offset, hex(address + offset), word, annotation];
        }
#else
        for (size_t offset = 0; offset < bytes.length; offset += 16) {
            [listing appendFormat:@"  +%04zx ", offset];
            for (size_t i = offset; i < MIN(offset + 16, bytes.length); i++) [listing appendFormat:@"%02x ", ((const uint8_t *)bytes.bytes)[i]];
            [listing appendString:@"\n"];
        }
#endif
        function[@"calls"] = calls; [functions addObject:function]; [listing appendString:@"\n"];
    }
    if (![listing writeToFile:[output stringByAppendingPathComponent:@"instructions.txt"] atomically:YES encoding:NSUTF8StringEncoding error:error]) return nil;
    return functions;
}

static int selfTest(void) {
    uint8_t valid[] = {0xe5, 0x8e, 0x26}, overflow[] = {255,255,255,255,255,255,255,255,255,2}, truncated[] = {128};
    size_t p = 0; uint64_t value = 0;
    if (!uleb(valid, sizeof valid, &p, &value) || value != 624485) return 1;
    p = 0; if (uleb(overflow, sizeof overflow, &p, &value)) return 1;
    p = 0; if (uleb(truncated, sizeof truncated, &p, &value)) return 1;
    if (directBranch(0x1000, 0x97ffffff) != 0xffc || directBranch(0x1000, 0x94000002) != 0x1008) return 1;
    SurveyImage *image = [SurveyImage new]; image.base = 0; image.symbols = [NSMutableArray new];
    image.executableRanges = [NSMutableArray new]; image.warnings = [NSMutableArray new];
    // A minimal trie exporting _Cursor, then malformed/cyclic trees.
    uint8_t trie[] = {0,1,'_','C','u','r','s','o','r',0,11,2,0,0,0};
    surveyExports(image, [NSData dataWithBytes:trie length:sizeof trie]);
    if (image.symbols.count != 1 || ![image.symbols[0][@"name"] isEqualToString:@"Cursor"] || image.warnings.count) return 1;
    [image.symbols removeAllObjects];
    uint8_t shared[] = {0,2,'_','C','u','r','s','o','r','A',0,22,'_','C','u','r','s','o','r','B',0,22,2,0,0,0};
    surveyExports(image, [NSData dataWithBytes:shared length:sizeof shared]);
    if (image.symbols.count != 2 || image.warnings.count) return 1;
    uint8_t bad[] = {127}; surveyExports(image, [NSData dataWithBytes:bad length:sizeof bad]);
    if (!image.warnings.count) return 1;
    [image.warnings removeAllObjects];
    uint8_t cycle[] = {0,1,'a',0,0}; surveyExports(image, [NSData dataWithBytes:cycle length:sizeof cycle]);
    if (!image.warnings.count) return 1;
    puts("PASS: ULEB bounds/overflow, signed branches, shared export nodes and malformed/cyclic trie rejection");
    return 0;
}

int main(int argc, const char *argv[]) { @autoreleasepool {
    if (argc == 2 && !strcmp(argv[1], "--self-test")) return selfTest();
    if (argc < 2) { fprintf(stderr, "Usage: cursor-symbols OUTPUT_DIRECTORY [--probe NAME]...\n"); return 64; }
    NSString *output = @(argv[1]);
    NSMutableArray *names = [@[@"CGSRegisterCursorWithImages", @"SLSRegisterCursorWithImages",
        @"SLSRegisterCursorWithImages2", @"CGSRegisterCursorWithImages2", @"CGSRegisterCursorWithData",
        @"SLSRegisterCursorWithData", @"CGSRegisterCursorWithData2", @"SLSRegisterCursorWithData2",
        @"_CGSRegisterCursorImages", @"_SLSRegisterCursorImages", @"CGSCopyRegisteredCursorImages",
        @"SLSCopyRegisteredCursorImages", @"CGSGetConnectionPortById", @"SLSGetConnectionPortById",
        @"CGSMainConnectionID", @"SLSMainConnectionID", @"CGSSetCursor", @"SLSSetCursor",
        @"CGSSetRegisteredCursor", @"SLSSetRegisteredCursor", @"mach_msg", @"mach_msg2", @"mach_msg_overwrite"] mutableCopy];
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--probe") || i + 1 >= argc || strlen(argv[i + 1]) > 512) return 64;
        [names addObject:@(argv[++i])];
    }
    NSError *error = nil;
    if (![[NSFileManager defaultManager] createDirectoryAtPath:output withIntermediateDirectories:YES attributes:nil error:&error]) {
        fprintf(stderr, "%s\n", error.localizedDescription.UTF8String); return 2;
    }
    NSArray *paths = @[@"/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight",
        @"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
        @"/System/Library/Frameworks/ApplicationServices.framework/Frameworks/HIServices.framework/HIServices",
        @"/System/Library/Frameworks/Carbon.framework/Frameworks/HIToolbox.framework/HIToolbox"];
    NSMutableArray<SurveyImage *> *images = [NSMutableArray new]; NSMutableArray *libraries = [NSMutableArray new];
    for (NSString *path in paths) {
        void *handle = dlopen(path.UTF8String, RTLD_LAZY | RTLD_LOCAL);
        NSMutableDictionary *library = [@{@"requestedPath": path, @"loaded": @(handle != NULL)} mutableCopy];
        if (!handle) { const char *message = dlerror(); if (message) library[@"error"] = @(message); }
        [libraries addObject:library];
        if (!handle) continue;
        BOOL found = NO;
        for (uint32_t i = 0, count = _dyld_image_count(); i < count; i++)
            if ([@(_dyld_get_image_name(i)).lastPathComponent isEqualToString:path.lastPathComponent]) {
                SurveyImage *image = surveyImage(i, handle); [images addObject:image]; found = YES; break;
            }
        if (!found) library[@"warning"] = @"Loaded framework was not found in the dyld image list.";
        // Keep handles loaded until process exit so captured addresses remain valid.
    }
    NSMutableArray *probes = [NSMutableArray new];
    for (NSString *name in names) {
        for (NSUInteger i = 0; i <= images.count; i++) {
            SurveyImage *image = i < images.count ? images[i] : nil;
            void *address = dlsym(image ? image.handle : RTLD_DEFAULT, name.UTF8String);
            NSMutableDictionary *probe = [@{@"requestedSymbol": name, @"scope": image ? image.path : @"RTLD_DEFAULT",
                                             @"found": @(address != NULL)} mutableCopy];
            if (address) [probe addEntriesFromDictionary:describe((uintptr_t)address)];
            [probes addObject:probe];
        }
    }
    NSArray *functions = dumpCode(images, probes, output, &error);
    if (!functions) { fprintf(stderr, "%s\n", error.localizedDescription.UTF8String); return 3; }
    NSMutableArray *imageReports = [NSMutableArray new];
    NSMutableString *tsv = [NSMutableString stringWithString:@"image\tsource\tname\taddress\timage_offset\texecutable\n"];
    for (SurveyImage *image in images) {
        [imageReports addObject:@{@"path": image.path, @"uuid": image.uuid, @"base": hex(image.base),
            @"slide": hex(image.slide), @"functionStartsCount": @(image.starts.count),
            @"symbols": image.symbols, @"warnings": image.warnings}];
        for (NSDictionary *symbol in image.symbols)
            [tsv appendFormat:@"%@\t%@\t%@\t%@\t%@\t%@\n", image.path, symbol[@"source"], symbol[@"name"],
                symbol[@"address"] ?: @"", symbol[@"imageOffset"] ?: @"", symbol[@"executable"] ?: @NO];
    }
    for (NSDictionary *probe in probes) if ([probe[@"found"] boolValue])
        [tsv appendFormat:@"%@\tdlsym\t%@\t%@\t%@\t%@\n", probe[@"scope"], probe[@"requestedSymbol"],
            probe[@"address"], probe[@"imageOffset"] ?: @"", @(imageForAddress(images, strtoull([probe[@"address"] UTF8String], NULL, 16)) != nil)];
#if defined(__arm64__)
    NSString *architecture = @"arm64";
#else
    NSString *architecture = @"x86_64";
#endif
    NSDictionary *report = @{@"schema": @1, @"mode": @"read-only current-process image survey; no private function invocation",
        @"osVersion": systemString("kern.osproductversion"), @"build": systemString("kern.osversion"),
        @"architecture": architecture, @"processTranslated": translatedProcess(),
        @"libraries": libraries, @"images": imageReports, @"probes": probes, @"functions": functions,
        @"limits": @{@"functions": @(maxFunctions), @"bytesPerFunction": @(maxFunctionBytes), @"callDepth": @2},
        @"notes": @[@"Image discovery uses dyld headers, not SLSRegisterCursorWithImages2.",
                    @"Missing dlsym entries do not stop collection or prove a function is absent from the OS.",
                    @"Shared-cache stripped local symbols may not be available in per-image tables.",
                    @"Addresses include ASLR; retain UUID and imageOffset for comparison.",
                    @"Code windows and call targets do not verify an ABI, IPC protocol or >24-frame support."]};
    NSData *json = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:&error];
    if (!json || ![json writeToFile:[output stringByAppendingPathComponent:@"report.json"] options:NSDataWritingAtomic error:&error] ||
        ![tsv writeToFile:[output stringByAppendingPathComponent:@"symbols.tsv"] atomically:YES encoding:NSUTF8StringEncoding error:&error]) {
        fprintf(stderr, "%s\n", error.localizedDescription.UTF8String); return 3;
    }
    NSMutableString *summary = [NSMutableString stringWithFormat:@"Mousecape cursor symbol survey\nmacOS %@ (%@), %@\n\n", report[@"osVersion"], report[@"build"], architecture];
    for (SurveyImage *image in images)
        [summary appendFormat:@"%@\n  UUID %@; %lu related symbol records; %lu function starts\n  %@\n",
            image.path.lastPathComponent, image.uuid, (unsigned long)image.symbols.count, (unsigned long)image.starts.count,
            image.warnings.count ? [image.warnings componentsJoinedByString:@"\n  "] : @"Image tables read successfully."];
    [summary appendString:@"\nNamed probes (found / missing in RTLD_DEFAULT):\n"];
    for (NSDictionary *probe in probes) if ([probe[@"scope"] isEqual:@"RTLD_DEFAULT"])
        [summary appendFormat:@"  %@: %@\n", probe[@"requestedSymbol"], [probe[@"found"] boolValue] ? @"found" : @"missing"];
    [summary appendFormat:@"\nCaptured %lu code windows. See report.json, symbols.tsv, instructions.txt and code/.\nMissing symbols are diagnostic results; this tool does not enable long animations.\n", (unsigned long)functions.count];
    if (![summary writeToFile:[output stringByAppendingPathComponent:@"summary.txt"] atomically:YES encoding:NSUTF8StringEncoding error:&error]) return 3;
    fputs(summary.UTF8String, stdout);
    return images.count ? 0 : 4;
}}
