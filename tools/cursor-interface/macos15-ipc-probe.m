// Experimental standalone probe for the user-captured arm64 24H241 image.
// Never activates a cursor, resets cursors, or changes Mousecape preferences.
#import <Cocoa/Cocoa.h>
#import <CommonCrypto/CommonDigest.h>
#include <dlfcn.h>
#include <libunwind.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/loader.h>
#include <sys/sysctl.h>
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

typedef int (*MainConnection)(void);
typedef CGError (*RegisterImages)(int,const char*,bool,bool,CGSize,CGPoint,NSUInteger,CGFloat,CFArrayRef,int*);
typedef CGError (*CopyImages)(int,const char*,CGSize*,CGPoint*,NSUInteger*,CGFloat*,CFArrayRef*);
typedef mach_port_t (*ConnectionPort)(int);
// Confirmed register/stack placement in the captured caller and IPC marshaller.
// The existing 24H241 routine supplies its own Mach message format and IDs.
typedef CGError (*RegisterIPC)(mach_port_t,const char*,uint32_t,uint32_t,float,float,float,float,
                              uint32_t,float,const int32_t*,uint32_t,const uint32_t*,uint32_t,int*);
static ConnectionPort portFunction;
static RegisterIPC ipcFunction;
static const CGSize testSize = {16,12};
static const CGPoint testHotSpot = {3,5};
static const CGFloat testInterval = 1.0/30;
static uint32_t challenge;
static void timeoutHandler(int signalNumber) {
    (void)signalNumber;
    const char message[]="probe_status=timeout exit_code=124\n";
    (void)write(STDERR_FILENO,message,sizeof message-1);
    _exit(124);
}

typedef struct {
    const char *name, *hash;
    size_t length;
    uint64_t imageOffset;
} Fingerprint;
static const Fingerprint fingerprints[] = {
    {"SLSRegisterCursorWithImages","f2a6d566a350440377c388c156c233703123aceef7c52da125743981e72ed855",804,0x2d3e64},
    {"CGSGetConnectionPortById","2dfe46aaea3aef0523d52dd49cb709753e8b601f820723cb96877caf6c29c1b7",264,0x45ac},
    {"_CGSRegisterCursorImages","488b7d0ba411b852eda2f3526e1135223b723b8a93ef85c76b47012b5e965434",696,0xe6cc},
};
static NSString *expectedUUID = @"D1990A1D-4164-3B9F-A7A0-3E6573315550";
static NSString *hex(uint64_t n) { return [NSString stringWithFormat:@"0x%llx",(unsigned long long)n]; }
static NSString *sysString(const char *key) {
    char bytes[512] = {0}; size_t size = sizeof bytes;
    return sysctlbyname(key,bytes,&size,NULL,0)==0 ? @(bytes) : @"unknown";
}
static NSData *readMemory(uint64_t address,size_t length) {
    if (!address || !length || length>4*1024*1024 || address>UINT64_MAX-length) return nil;
    NSMutableData *data=[NSMutableData dataWithLength:length]; mach_vm_size_t copied=0;
    return mach_vm_read_overwrite(mach_task_self(),address,length,(mach_vm_address_t)data.mutableBytes,&copied)==KERN_SUCCESS &&
        copied==length ? data : nil;
}
static NSString *digest(NSData *data) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(data.bytes,(CC_LONG)data.length,hash);
    NSMutableString *text=[NSMutableString new];
    for (NSUInteger i=0;i<sizeof hash;i++) [text appendFormat:@"%02x",hash[i]];
    return text;
}
static uint64_t branchTarget(uint64_t pc,uint32_t word) {
    int64_t displacement=word&0x03ffffff;
    if (displacement&0x02000000) displacement-=0x04000000;
    return pc+displacement*4;
}
static NSString *validateBytes(NSString *build,NSString *uuid,NSArray<NSData*> *bytes) {
    if (![build isEqual:@"24H241"]) return @"build-mismatch";
    if (![uuid isEqual:expectedUUID]) return @"uuid-mismatch";
    if (bytes.count!=3) return @"missing-function-bytes";
    for (NSUInteger i=0;i<3;i++)
        if (bytes[i].length!=fingerprints[i].length ||
            ![digest(bytes[i]) isEqual:@(fingerprints[i].hash)]) return @"function-fingerprint-mismatch";
    const uint8_t *entry=bytes[0].bytes;
    uint32_t guard[3],portCall,ipcCall;
    memcpy(guard,entry+0x84,sizeof guard);
    memcpy(&portCall,entry+0x2c8,4); memcpy(&ipcCall,entry+0x304,4);
    if (guard[0]!=0xd1006488 || guard[1]!=0xb100611f || guard[2]!=0x54000683 ||
        (portCall&0xfc000000)!=0x94000000 || (ipcCall&0xfc000000)!=0x94000000 ||
        branchTarget(fingerprints[0].imageOffset+0x2c8,portCall)!=fingerprints[1].imageOffset ||
        branchTarget(fingerprints[0].imageOffset+0x304,ipcCall)!=fingerprints[2].imageOffset)
        return @"call-layout-mismatch";
    return nil;
}
static NSString *imageUUID(uint64_t base) {
    NSData *data=readMemory(base,sizeof(struct mach_header_64));
    struct mach_header_64 header={0}; if (data) memcpy(&header,data.bytes,sizeof header);
    if (header.magic!=MH_MAGIC_64 || header.sizeofcmds>4*1024*1024 || header.ncmds>65536) return nil;
    data=readMemory(base+sizeof header,header.sizeofcmds); if (!data) return nil;
    size_t offset=0;
    for (uint32_t i=0;i<header.ncmds;i++) {
        if (offset>data.length || data.length-offset<sizeof(struct load_command)) return nil;
        const struct load_command *command=(const void *)((const uint8_t*)data.bytes+offset);
        if (command->cmdsize<sizeof(*command) || command->cmdsize>data.length-offset) return nil;
        if (command->cmd==LC_UUID && command->cmdsize>=sizeof(struct uuid_command))
            return [[NSUUID alloc] initWithUUIDBytes:((const struct uuid_command*)command)->uuid].UUIDString;
        offset+=command->cmdsize;
    }
    return nil;
}
static BOOL exactSymbol(void *address,const char *name,void *base,size_t expectedLength,NSMutableDictionary *record) {
    Dl_info symbol={0};
    if (!dladdr(address,&symbol) || symbol.dli_fbase!=base || symbol.dli_saddr!=address ||
        !symbol.dli_sname || strcmp(symbol.dli_sname,name)) return NO;
    unw_context_t context; unw_cursor_t cursor; unw_proc_info_t bounds;
    uintptr_t start=(uintptr_t)address;
    if (unw_getcontext(&context) || unw_init_local(&cursor,&context) ||
        unw_set_reg(&cursor,UNW_REG_IP,start+4) || unw_get_proc_info(&cursor,&bounds)) {
        record[@"boundaryError"]=@"unwind-information-unavailable"; return NO;
    }
    record[@"actualLength"]=@(bounds.end_ip-bounds.start_ip);
    record[@"actualStart"]=hex(bounds.start_ip);
    return bounds.start_ip==start && bounds.end_ip==start+expectedLength;
}
static NSString *resolveProfile(void *sky,NSMutableDictionary *report) {
    if (![sysString("kern.osversion") isEqual:@"24H241"]) return @"build-mismatch";
    uint8_t *entry=dlsym(sky,"SLSRegisterCursorWithImages");
    Dl_info image={0};
    if (!entry || !dladdr(entry,&image) || !image.dli_fbase) return @"entry-unavailable";
    uint64_t base=(uintptr_t)image.dli_fbase;
    NSString *uuid=imageUUID(base);
    report[@"skyLightUUID"]=uuid ?: @"unknown"; report[@"skyLightBase"]=hex(base);
    if ((uintptr_t)entry-base!=fingerprints[0].imageOffset) return @"entry-image-offset-mismatch";
    NSData *entryBytes=readMemory((uintptr_t)entry,fingerprints[0].length);
    if (!entryBytes || ![digest(entryBytes) isEqual:@(fingerprints[0].hash)]) return @"entry-fingerprint-mismatch";
    uint32_t portCall,ipcCall;
    memcpy(&portCall,(const uint8_t*)entryBytes.bytes+0x2c8,4);
    memcpy(&ipcCall,(const uint8_t*)entryBytes.bytes+0x304,4);
    uint64_t targets[]={ (uintptr_t)entry, branchTarget((uintptr_t)entry+0x2c8,portCall), branchTarget((uintptr_t)entry+0x304,ipcCall) };
    NSMutableArray *bytes=[NSMutableArray new],*records=[NSMutableArray new];
    report[@"functions"]=records;
    for (NSUInteger i=0;i<3;i++) {
        NSMutableDictionary *record=[@{@"name":@(fingerprints[i].name),@"address":hex(targets[i]),
            @"imageOffset":hex(targets[i]-base),@"expectedLength":@(fingerprints[i].length)} mutableCopy];
        [records addObject:record];
        if (targets[i]-base!=fingerprints[i].imageOffset) return @"target-image-offset-mismatch";
        NSData *data=readMemory(targets[i],fingerprints[i].length);
        if (!data) return @"function-read-failed";
        record[@"sha256"]=digest(data); [bytes addObject:data];
        if (!exactSymbol((void*)(uintptr_t)targets[i],fingerprints[i].name,image.dli_fbase,fingerprints[i].length,record))
            return @"function-symbol-or-boundary-mismatch";
    }
    NSString *failure=validateBytes(sysString("kern.osversion"),uuid,bytes);
    if (failure) return failure;
    portFunction=(ConnectionPort)(uintptr_t)targets[1]; ipcFunction=(RegisterIPC)(uintptr_t)targets[2];
    return nil;
}

static CGContextRef bitmap(size_t width,size_t height) {
    CGColorSpaceRef space=CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
    CGContextRef context=CGBitmapContextCreate(NULL,width,height,8,width*4,space,(CGBitmapInfo)kCGImageAlphaPremultipliedLast);
    CGColorSpaceRelease(space); return context;
}
static CGImageRef newSheet(NSUInteger frames,NSUInteger scale) {
    size_t width=testSize.width*scale,height=testSize.height*scale;
    CGContextRef context=bitmap(width,height*frames); if (!context) return NULL;
    CGContextSetRGBFillColor(context,0,0,0,1); CGContextFillRect(context,CGRectMake(0,0,width,height*frames));
    CGContextSetRGBFillColor(context,1,1,1,1);
    for (NSUInteger frame=0;frame<frames;frame++) {
        for (NSUInteger bit=0;bit<9;bit++) if (frame&(1u<<bit))
            CGContextFillRect(context,CGRectMake(bit*scale,frame*height,scale,scale));
        for (NSUInteger bit=0;bit<32;bit++) if (challenge&(1u<<bit))
            CGContextFillRect(context,CGRectMake((bit%16)*scale,frame*height+(2+bit/16)*scale,scale,scale));
    }
    CGImageRef image=CGBitmapContextCreateImage(context); CGContextRelease(context); return image;
}
static NSData *canonicalPixels(CGImageRef image) {
    size_t width=CGImageGetWidth(image),height=CGImageGetHeight(image);
    if (!width || !height || width>512 || height>32768) return nil;
    CGContextRef context=bitmap(width,height); if (!context) return nil;
    CGContextSetBlendMode(context,kCGBlendModeCopy);
    CGContextDrawImage(context,CGRectMake(0,0,width,height),image);
    NSData *data=[NSData dataWithBytes:CGBitmapContextGetData(context) length:width*height*4];
    CGContextRelease(context); return data;
}
static BOOL sheetMatches(CGImageRef expected,NSArray *returned) {
    NSData *wanted=canonicalPixels(expected); if (!wanted) return NO;
    for (id item in returned) {
        CGImageRef received=(__bridge CGImageRef)item;
        if (CFGetTypeID((__bridge CFTypeRef)item)==CGImageGetTypeID() &&
            CGImageGetWidth(received)==CGImageGetWidth(expected) && CGImageGetHeight(received)==CGImageGetHeight(expected) &&
            [wanted isEqualToData:canonicalPixels(received)]) return YES;
    }
    return NO;
}
static CGError nativeRegister(int connection,const char *name,bool global,bool instantly,CGSize size,CGPoint hotspot,
                              NSUInteger frames,CGFloat interval,CFArrayRef array,int *seed) {
    // Only this standalone test's two fixed representations are accepted.
    if (!portFunction || !ipcFunction || global || instantly || !name || strlen(name)>=128 || !seed ||
        frames<1 || frames>512 || CFArrayGetCount(array)!=2 || !CGSizeEqualToSize(size,testSize) ||
        !CGPointEqualToPoint(hotspot,testHotSpot) || interval!=testInterval) return kCGErrorIllegalArgument;
    NSArray *images=(__bridge NSArray*)array; int32_t descriptors[8]={0}; size_t count=0;
    for (NSUInteger i=0;i<2;i++) {
        CGImageRef image=(__bridge CGImageRef)images[i];
        size_t width=CGImageGetWidth(image),height=CGImageGetHeight(image),scale=i+1;
        if (width!=16*scale || height!=12*scale*frames) return kCGErrorIllegalArgument;
        descriptors[i*4]=(int32_t)width; descriptors[i*4+1]=(int32_t)height;
        descriptors[i*4+2]=(int32_t)count; descriptors[i*4+3]=(int32_t)(width*height); count+=width*height;
    }
    uint32_t *pixels=calloc(count,sizeof(*pixels)); if (!pixels) return kCGErrorCannotComplete;
    CGColorSpaceRef space=CGColorSpaceCreateDeviceRGB();
    for (NSUInteger i=0;i<2;i++) {
        int32_t *d=descriptors+i*4;
        CGContextRef context=CGBitmapContextCreate(pixels+d[2],d[0],d[1],8,d[0]*4,space,
            kCGBitmapByteOrder32Little|kCGImageAlphaPremultipliedFirst);
        if (!context) { CGColorSpaceRelease(space); free(pixels); return kCGErrorCannotComplete; }
        CGContextSetBlendMode(context,kCGBlendModeCopy);
        CGContextDrawImage(context,CGRectMake(0,0,d[0],d[1]),(__bridge CGImageRef)images[i]); CGContextRelease(context);
    }
    CGColorSpaceRelease(space);
    char paddedName[128]={0}; strlcpy(paddedName,name,sizeof paddedName); *seed=0;
    mach_port_t port=portFunction(connection);
    if (!port) { free(pixels); return kCGErrorInvalidConnection; }
    CGError result=ipcFunction(port,paddedName,0,0,size.width,size.height,hotspot.x,hotspot.y,(uint32_t)frames,
                              (float)interval,descriptors,8,pixels,(uint32_t)count,seed);
    free(pixels); return result;
}
static NSDictionary *checkCase(RegisterImages reg,CopyImages copy,int connection,NSUInteger frames,NSString *path) {
    NSMutableDictionary *result=[@{@"path":path,@"requestedFrames":@(frames),@"match":@NO} mutableCopy];
    NSMutableArray *images=[NSMutableArray new];
    for (NSUInteger scale=1;scale<=2;scale++) {
        CGImageRef image=newSheet(frames,scale);
        if (!image) { result[@"error"]=@"bitmap-allocation-failed"; return result; }
        [images addObject:CFBridgingRelease(image)];
    }
    NSString *name=[NSString stringWithFormat:@"org.mousecape.macos15-ipc-probe.v1.%@.%lu",path,(unsigned long)frames];
    int seed=0;
    printf("case path=%s frames=%lu stage=register\n",path.UTF8String,(unsigned long)frames);
    CGError error=reg(connection,name.UTF8String,false,false,testSize,testHotSpot,frames,testInterval,(__bridge CFArrayRef)images,&seed);
    result[@"registerError"]=@(error); result[@"seed"]=@(seed);
    if (error) { printf("case path=%s frames=%lu register_error=%d\n",path.UTF8String,(unsigned long)frames,error); return result; }
    CGSize size=CGSizeZero; CGPoint hotspot=CGPointZero; NSUInteger actual=0; CGFloat interval=0; CFArrayRef returned=NULL;
    error=copy(connection,name.UTF8String,&size,&hotspot,&actual,&interval,&returned);
    NSArray *received=CFBridgingRelease(returned); NSUInteger matched=0;
    BOOL geometry=CGSizeEqualToSize(size,testSize) && CGPointEqualToPoint(hotspot,testHotSpot);
    if (!error && actual==frames && received.count>=2)
        for (id image in images) if (sheetMatches((__bridge CGImageRef)image,received)) matched++;
    BOOL success=!error && actual==frames && fabs(interval-testInterval)<1e-5 && geometry && matched==2;
    result[@"copyError"]=@(error); result[@"actualFrames"]=@(actual); result[@"interval"]=@(interval);
    result[@"geometryMatch"]=@(geometry); result[@"matchedSheets"]=@(matched); result[@"returnedSheets"]=@(received.count);
    result[@"match"]=success ? @YES : @NO;
    printf("case path=%s frames=%lu actual=%lu copy_error=%d interval=%.9f geometry=%s sheets=%lu/2 match=%s\n",
        path.UTF8String,(unsigned long)frames,(unsigned long)actual,error,interval,geometry?"yes":"no",(unsigned long)matched,success?"yes":"no");
    return result;
}

static NSArray *mockSheets;
static NSUInteger mockFrames;
static CGFloat mockInterval;
static int mockMode,copyCount;
static mach_port_t mockPort(int connection) { return connection==1 ? 42 : 0; }
static CGError mockIPC(mach_port_t port,const char *name,uint32_t global,uint32_t instantly,
                      float width,float height,float x,float y,uint32_t frames,float interval,
                      const int32_t *descriptors,uint32_t descriptorCount,const uint32_t *pixels,
                      uint32_t pixelCount,int *seed) {
    if (port!=42 || !name || global || instantly || width!=16 || height!=12 || x!=3 || y!=5 ||
        descriptorCount!=8 || frames!=512 || fabs(interval-testInterval)>1e-5) return kCGErrorIllegalArgument;
    NSMutableArray *images=[NSMutableArray new]; size_t offset=0;
    for (NSUInteger i=0;i<2;i++) {
        const int32_t *d=descriptors+i*4;
        if (d[0]!=(int32_t)(16*(i+1)) || d[1]!=(int32_t)(12*frames*(i+1)) ||
            d[2]!=(int32_t)offset || d[3]!=d[0]*d[1] || offset+d[3]>pixelCount) return kCGErrorIllegalArgument;
        CGColorSpaceRef space=CGColorSpaceCreateDeviceRGB();
        CGContextRef context=CGBitmapContextCreate(NULL,d[0],d[1],8,d[0]*4,space,
            kCGBitmapByteOrder32Little|kCGImageAlphaPremultipliedFirst);
        CGColorSpaceRelease(space); if (!context) return kCGErrorCannotComplete;
        memcpy(CGBitmapContextGetData(context),pixels+d[2],(size_t)d[3]*4);
        [images addObject:CFBridgingRelease(CGBitmapContextCreateImage(context))]; CGContextRelease(context);
        offset+=d[3];
    }
    if (offset!=pixelCount) return kCGErrorIllegalArgument;
    mockSheets=images; mockFrames=frames; mockInterval=interval; *seed=456;
    return kCGErrorSuccess;
}
static CGError mockRegister(int c,const char*n,bool g,bool i,CGSize s,CGPoint h,NSUInteger f,CGFloat d,CFArrayRef a,int*seed) {
    (void)c;(void)n;(void)s;(void)h; if (g || i) abort(); *seed=123;
    mockSheets=(__bridge NSArray*)a; mockFrames=f; mockInterval=d;
    return mockMode==1 ? kCGErrorFailure : kCGErrorSuccess;
}
static CGError mockCopy(int c,const char*n,CGSize*s,CGPoint*h,NSUInteger*f,CGFloat*d,CFArrayRef*a) {
    (void)c;(void)n; copyCount++; *s=testSize; *h=testHotSpot;
    *f=mockMode==2 ? 24 : mockFrames; *d=mockInterval;
    NSArray *sheets=mockSheets;
    if (mockMode==3) {
        uint32_t saved=challenge; challenge^=1; NSMutableArray *changed=[NSMutableArray new];
        for (NSUInteger scale=1;scale<=2;scale++) [changed addObject:CFBridgingRelease(newSheet(mockFrames,scale))];
        challenge=saved; sheets=changed;
    }
    *a=(CFArrayRef)CFBridgingRetain(sheets); return kCGErrorSuccess;
}
static int selfTest(NSString *fixtures) {
    challenge=0x12345678; mockMode=0; copyCount=0;
    if (![checkCase(mockRegister,mockCopy,1,512,@"mock")[@"match"] boolValue]) return 1;
    mockMode=1;
    if ([checkCase(mockRegister,mockCopy,1,25,@"mock")[@"match"] boolValue] || copyCount!=1) return 1;
    mockMode=2; if ([checkCase(mockRegister,mockCopy,1,25,@"mock")[@"match"] boolValue]) return 1;
    mockMode=3; if ([checkCase(mockRegister,mockCopy,1,25,@"mock")[@"match"] boolValue]) return 1;
    mockMode=0; portFunction=mockPort; ipcFunction=mockIPC;
    if (![checkCase(nativeRegister,mockCopy,1,512,@"packed-mock")[@"match"] boolValue]) return 1;
    int seed=0;
    if (nativeRegister(1,"test",true,false,testSize,testHotSpot,512,testInterval,
        (__bridge CFArrayRef)mockSheets,&seed)!=kCGErrorIllegalArgument) return 1;
    if (fixtures) {
        NSMutableArray<NSData*> *bytes=[NSMutableArray new];
        for (NSString *name in @[@"000.bin",@"013.bin",@"003.bin"]) {
            NSData *data=[NSData dataWithContentsOfFile:[fixtures stringByAppendingPathComponent:name]];
            if (!data) return 1; [bytes addObject:data];
        }
        if (validateBytes(@"24H241",expectedUUID,bytes)) return 1;
        if (!validateBytes(@"24H242",expectedUUID,bytes) || !validateBytes(@"24H241",@"wrong-UUID",bytes)) return 1;
        for (NSUInteger i=0;i<3;i++) {
            NSMutableArray *altered=[bytes mutableCopy]; NSMutableData *data=[bytes[i] mutableCopy];
            ((uint8_t*)data.mutableBytes)[data.length/2]^=1; altered[i]=data;
            if (!validateBytes(@"24H241",expectedUUID,altered)) return 1;
            altered[i]=[bytes[i] subdataWithRange:NSMakeRange(0,bytes[i].length-4)];
            if (!validateBytes(@"24H241",expectedUUID,altered)) return 1;
        }
    }
    puts("PASS: pixel packing and 512-frame readback; registration failure, truncation, stale-pixel and global-apply rejection; supplied fixtures checked");
    return 0;
}
static int runProbe(NSMutableDictionary *report) {
#if !defined(__arm64__)
    report[@"status"]=@"unsupported-architecture"; return 3;
#else
    if (![sysString("kern.osversion") isEqual:@"24H241"]) { report[@"status"]=@"build-mismatch"; return 3; }
    void *sky=dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight",RTLD_LAZY|RTLD_LOCAL);
    if (!sky) { report[@"status"]=@"skylight-unavailable"; return 3; }
    NSString *failure=resolveProfile(sky,report);
    if (failure) { report[@"status"]=failure; return 3; }
    report[@"profileVerified"]=@YES;
    puts("profile=verified build=24H241 uuid/offsets/symbols/boundaries/three-fingerprints=match");
    MainConnection main=dlsym(sky,"CGSMainConnectionID");
    RegisterImages standard=dlsym(sky,"CGSRegisterCursorWithImages");
    CopyImages copy=dlsym(sky,"CGSCopyRegisteredCursorImages");
    if (!main || !standard || !copy) { report[@"status"]=@"system-functions-unavailable"; return 3; }
    int connection=main();
    if (!connection) { report[@"status"]=@"windowserver-unavailable"; return 3; }
    NSMutableArray *cases=[NSMutableArray new]; report[@"cases"]=cases;
    NSDictionary *baseline=checkCase(standard,copy,connection,24,@"system"); [cases addObject:baseline];
    if (![baseline[@"match"] boolValue]) { report[@"status"]=@"system-baseline-failed"; return 2; }
    [cases addObject:checkCase(standard,copy,connection,25,@"system")];
    for (NSNumber *count in @[@1,@24,@25,@206,@512]) {
        NSDictionary *result=checkCase(nativeRegister,copy,connection,count.unsignedIntegerValue,@"native"); [cases addObject:result];
        if (![result[@"match"] boolValue]) {
            report[@"status"]=@"native-registration-or-readback-failed"; report[@"stoppedAtFrames"]=count; return 2;
        }
    }
    report[@"status"]=@"verified-native-through-512"; return 0;
#endif
}
int main(int argc,const char *argv[]) { @autoreleasepool {
    setvbuf(stdout,NULL,_IOLBF,0);
    if (argc>=2 && !strcmp(argv[1],"--self-test")) return argc<=3 ? selfTest(argc==3 ? @(argv[2]) : nil) : 64;
    if (argc!=2) { fprintf(stderr,"Usage: macos15-ipc-probe OUTPUT_DIRECTORY | --self-test [FIXTURE_DIRECTORY]\n"); return 64; }
    NSString *output=@(argv[1]); NSError *error=nil;
    if (![[NSFileManager defaultManager] createDirectoryAtPath:output withIntermediateDirectories:YES attributes:nil error:&error]) return 1;
    challenge=arc4random();
    NSMutableDictionary *report=[@{@"schema":@1,@"osVersion":sysString("kern.osproductversion"),@"build":sysString("kern.osversion"),
        @"profileVerified":@NO,@"challenge":hex(challenge),@"status":@"starting",
        @"mode":@"temporary non-global cursor registration/readback; global=false instantly=false",
        @"notes":@[@"Exact arm64 24H241 capture only. No runtime override for mismatches.",
            @"Uses fixed test cursor names and per-run pixel challenges.",
            @"Temporary registrations are not activated; current theme/preferences are not modified.",
            @"Names are reused on repeated runs; there is no per-name unregister API.",
            @"Successful readback does not test visible playback, real theme import or wake/display recovery."]} mutableCopy];
    printf("probe_schema=1 macOS=%s build=%s target=24H241\n",
        [report[@"osVersion"] UTF8String],[report[@"build"] UTF8String]);
    signal(SIGALRM,timeoutHandler); alarm(45);
    int result=runProbe(report); alarm(0); report[@"exitCode"]=@(result);
    printf("probe_status=%s exit_code=%d\n",[report[@"status"] UTF8String],result);
    NSData *json=[NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted|NSJSONWritingSortedKeys error:&error];
    if (!json || ![json writeToFile:[output stringByAppendingPathComponent:@"report.json"] options:NSDataWritingAtomic error:&error]) {
        fprintf(stderr,"Cannot write report: %s\n",error.localizedDescription.UTF8String); return 1;
    }
    return result;
}}
