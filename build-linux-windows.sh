#!/bin/sh
set -eu

cd "$(dirname "$0")"

for tool in git go make; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "error: required command '$tool' was not found in PATH" >&2
		exit 1
	fi
done

if [ "$(uname -s)" != Linux ]; then
	echo 'error: this build script must run on Linux' >&2
	exit 1
fi

case "$(uname -m)" in
	x86_64|amd64) ;;
	*) echo 'error: the Linux host must be x86_64/amd64' >&2; exit 1 ;;
esac

go_version=$(go env GOVERSION | sed 's/^go//')
go_major=$(printf '%s\n' "$go_version" | cut -d. -f1)
go_minor=$(printf '%s\n' "$go_version" | cut -d. -f2 | sed 's/[^0-9].*$//')
if [ "$go_major" -lt 1 ] || { [ "$go_major" -eq 1 ] && [ "$go_minor" -lt 16 ]; }; then
	echo "error: Go 1.16 or newer is required (found $go_version)" >&2
	exit 1
fi

echo '=== generating Windows descriptions'
make TARGETOS=windows TARGETARCH=amd64 descriptions

revision=$(git rev-parse HEAD)
if ! git diff --quiet || ! git diff --cached --quiet; then
	revision="${revision}+"
fi
revision_date=$(git log -n 1 --format=%cd --date=format:%Y%m%d-%H%M%S)
ldflags="-s -w -X github.com/google/syzkaller/prog.GitRevision=${revision} -X github.com/google/syzkaller/prog.gitRevisionDate=${revision_date}"

mkdir -p bin/windows_amd64

echo "=== building Linux host tools at ${revision}"
CGO_ENABLED=0 GO111MODULE=on GOOS=linux GOARCH=amd64 \
	go build -mod=mod -ldflags="$ldflags" -o bin/syz-manager github.com/google/syzkaller/syz-manager
CGO_ENABLED=0 GO111MODULE=on GOOS=linux GOARCH=amd64 \
	go build -mod=mod -ldflags="$ldflags" -o bin/syz-repro github.com/google/syzkaller/tools/syz-repro

echo "=== building Windows target tools at ${revision}"
for package in syz-fuzzer tools/syz-execprog tools/syz-stress; do
	case "$package" in
		syz-fuzzer) output=syz-fuzzer.exe ;;
		tools/syz-execprog) output=syz-execprog.exe ;;
		tools/syz-stress) output=syz-stress.exe ;;
	esac
	CGO_ENABLED=0 GO111MODULE=on GOOS=windows GOARCH=amd64 \
		go build -mod=mod -ldflags="$ldflags" \
		-tags="syz_target syz_os_windows syz_arch_amd64" \
		-o "bin/windows_amd64/$output" "github.com/google/syzkaller/$package"
done

printf '%s\n' "$revision" > bin/windows_amd64/build-revision.txt
printf '%s\n' "$revision_date" > bin/windows_amd64/build-revision-date.txt
echo "=== Linux and Go binaries built at ${revision}"
echo '=== copy this checkout to Windows and run build-executor.bat'
