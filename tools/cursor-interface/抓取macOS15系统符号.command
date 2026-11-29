#!/bin/zsh -f
setopt PIPE_FAIL
umask 077

script_dir=$0:A:h
report_dir=""
scratch_dir=""
typeset -a extra_probes
extra_probes=()

usage() {
    print -r -- "用法：zsh \"$0\" [--output 新报告目录] [--probe 额外符号名]"
    print -- "默认在脚本旁生成报告目录和 ZIP。预编译采集器不需要 Xcode；从源码运行需要 Command Line Tools。"
}
while (( $# )); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --output)
            (( $# >= 2 )) || { usage >&2; exit 64; }
            [[ -z $report_dir ]] || { print -u2 -- "--output 只能指定一次。"; exit 64; }
            report_dir=$2:A
            shift 2 ;;
        --probe)
            (( $# >= 2 )) || { usage >&2; exit 64; }
            extra_probes+=(--probe "$2")
            shift 2 ;;
        *) usage >&2; exit 64 ;;
    esac
done

if [[ -n $report_dir ]]; then
    /bin/mkdir -- "$report_dir" || { print -u2 -- "请指定尚不存在的报告目录。"; exit 2; }
else
    report_dir=$(/usr/bin/mktemp -d "$script_dir/Mousecape-Symbols-$(/bin/date +%Y%m%d-%H%M%S)-XXXXXX")
    if [[ -z $report_dir || ! -d $report_dir ]]; then
        report_dir=$(/usr/bin/mktemp -d "/private/tmp/Mousecape-Symbols-$(/bin/date +%Y%m%d-%H%M%S)-XXXXXX") || exit 2
    fi
fi
trap 'if [[ -n $scratch_dir && -d $scratch_dir ]]; then /bin/rm -rf -- "$scratch_dir"; fi' EXIT

collector="$script_dir/cursor-symbols"
if [[ ! -x $collector ]]; then
    if [[ ! -f "$script_dir/cursor-symbols.m" ]] || ! /usr/bin/xcode-select -p > /dev/null 2>&1; then
        print -u2 -- "未找到预编译采集器或编译工具。请完整解压采集包，保留脚本与 cursor-symbols 在同一目录。"
        exit 2
    fi
    scratch_dir=$(/usr/bin/mktemp -d /private/tmp/mousecape-symbol-build.XXXXXX) || exit 2
    collector="$scratch_dir/cursor-symbols"
    print -- "正在编译本机采集器…"
    if ! /usr/bin/xcrun clang -fobjc-arc -Wno-deprecated-declarations -mmacosx-version-min=14.0 \
        -framework Foundation "$script_dir/cursor-symbols.m" -o "$collector" > "$report_dir/build.log" 2>&1; then
        /bin/cat "$report_dir/build.log" >&2
        print -u2 -- "编译失败，日志：$report_dir/build.log"
        exit 2
    fi
fi

print -- "正在采集 SkyLight、CoreGraphics 等镜像的光标符号和指令窗口…"
"$collector" "$report_dir" "$extra_probes[@]" 2>&1 | /usr/bin/tee "$report_dir/console.log"
collector_exit=$pipestatus[1]
archive_path="$report_dir.zip"
if [[ -e $archive_path ]]; then archive_path="$report_dir-$$.zip"; fi
archive_exit=0
/usr/bin/ditto -c -k --keepParent "$report_dir" "$archive_path" || archive_exit=$?
print -r -- "报告目录：$report_dir"
if (( archive_exit == 0 )); then print -r -- "报告压缩包：$archive_path"; fi
if (( collector_exit != 0 )); then
    print -u2 -- "采集未完整完成（退出码 $collector_exit），已保留可用报告和 console.log。"
    exit "$collector_exit"
fi
if (( archive_exit != 0 )); then exit "$archive_exit"; fi
print -- "采集完成。请把生成的 ZIP 发回，用于分析 macOS 15 的替代入口。"
