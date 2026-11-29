#!/bin/zsh -f
setopt PIPE_FAIL
umask 077
script_dir=$0:A:h
report_dir=""
scratch_dir=""
usage() {
    print -r -- "用法：zsh \"$0\" [--output 新报告目录]"
    print -- "目标：Apple Silicon macOS 15.8.3 / 24H241。注册不激活的临时测试光标并读回验证。"
}
while (( $# )); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --output)
            (( $# >= 2 )) || { usage >&2; exit 64; }
            [[ -z $report_dir ]] || { usage >&2; exit 64; }
            report_dir=$2:A
            shift 2 ;;
        *) usage >&2; exit 64 ;;
    esac
done
if [[ -n $report_dir ]]; then
    /bin/mkdir -- "$report_dir" || { print -u2 -- "请指定尚不存在的报告目录。"; exit 2; }
else
    report_dir=$(/usr/bin/mktemp -d "$script_dir/Mousecape-IPC-15-$(/bin/date +%Y%m%d-%H%M%S)-XXXXXX")
    if [[ -z $report_dir || ! -d $report_dir ]]; then
        report_dir=$(/usr/bin/mktemp -d "/private/tmp/Mousecape-IPC-15-$(/bin/date +%Y%m%d-%H%M%S)-XXXXXX") || exit 2
    fi
fi
trap 'if [[ -n $scratch_dir && -d $scratch_dir ]]; then /bin/rm -rf -- "$scratch_dir"; fi' EXIT
probe="$script_dir/macos15-ipc-probe"
if [[ ! -x $probe ]]; then
    if [[ ! -f "$script_dir/macos15-ipc-probe.m" ]] || ! /usr/bin/xcode-select -p > /dev/null 2>&1; then
        print -u2 -- "请完整解压验证包，并保持脚本与 macos15-ipc-probe 在同一目录。"
        exit 2
    fi
    scratch_dir=$(/usr/bin/mktemp -d /private/tmp/mousecape-ipc15-build.XXXXXX) || exit 2
    probe="$scratch_dir/macos15-ipc-probe"
    if ! /usr/bin/xcrun clang -fobjc-arc -Wno-deprecated-declarations -mmacosx-version-min=14.0 \
        -framework Cocoa "$script_dir/macos15-ipc-probe.m" -o "$probe" > "$report_dir/build.log" 2>&1; then
        /bin/cat "$report_dir/build.log" >&2
        exit 2
    fi
fi
print -- "正在校验系统函数并测试临时光标注册/回读，最长约 45 秒…"
"$probe" "$report_dir" 2>&1 | /usr/bin/tee "$report_dir/console.log"
probe_exit=$pipestatus[1]
{
    print -r -- "probe_exit=$probe_exit"
    print -r -- "finished_utc=$(/bin/date -u +%FT%TZ)"
} > "$report_dir/runner-result.txt"
archive_path="$report_dir.zip"
if [[ -e $archive_path ]]; then archive_path="$report_dir-$$.zip"; fi
archive_exit=0
/usr/bin/ditto -c -k --keepParent "$report_dir" "$archive_path" || archive_exit=$?
print -r -- "报告目录：$report_dir"
if (( archive_exit == 0 )); then print -r -- "报告 ZIP：$archive_path"; fi
case "$probe_exit" in
    0) print -- "全部注册和回读测试通过。请发回生成的报告 ZIP。" ;;
    3) print -- "系统版本、函数校验或桌面连接条件未满足，未开始注册测试。请发回报告 ZIP。" ;;
    124) print -- "验证超时，已保留 console.log。请发回报告 ZIP。" ;;
    *) print -- "注册或回读未通过，已在首次失败处停止。请发回报告 ZIP。" ;;
esac
if (( probe_exit != 0 )); then exit "$probe_exit"; fi
exit "$archive_exit"
