#!/bin/bash
set -euo pipefail
cd "$RUNNER_TEMP"
# Verified tag object and commit were checked via GitHub API before
# this lab build. No trust in a moving branch or system Git as donor.
/usr/bin/git clone --depth 1 --branch v2.56.1 https://github.com/git/git.git git-source
cd git-source
test "$(/usr/bin/git rev-parse refs/tags/v2.56.1)" = 766ce5124ba61f18476de30c3b3cc8ee846eeb34
test "$(/usr/bin/git rev-parse HEAD)" = 03b41523c576f26ad34085378717a0c1b287470f
test -f COPYING
export MACOSX_DEPLOYMENT_TARGET=14.0
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
/usr/bin/make -j 4 git NO_CURL=YesPlease NO_OPENSSL=YesPlease NO_GETTEXT=YesPlease NO_EXPAT=YesPlease ICONVDIR=/usr NO_PERL=YesPlease NO_PYTHON=YesPlease NO_TCLTK=YesPlease NO_RUST=YesPlease NO_APPLE_COMMON_CRYPTO=YesPlease NO_REGEX=YesPlease >"$RUNNER_TEMP/git-build.log" 2>&1 || { tail -60 "$RUNNER_TEMP/git-build.log"; exit 1; }
/usr/bin/lipo -archs git | grep -qw arm64
/usr/bin/otool -L git
/usr/bin/vtool -show-build git
shasum -a 256 git COPYING
mkdir -p "$RUNNER_TEMP/private-git/bin" "$RUNNER_TEMP/git-home"
cp git "$RUNNER_TEMP/private-git/bin/git"
G="$RUNNER_TEMP/private-git/bin/git"
export HOME="$RUNNER_TEMP/git-home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_OPTIONAL_LOCKS=0
export PATH="$RUNNER_TEMP/private-git/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export GIT_EXEC_PATH="$RUNNER_TEMP/private-git/bin"
test "$(command -v git)" = "$G"
test "$(git --exec-path)" = "$GIT_EXEC_PATH"
"$G" --version
test "$("$G" -C "$RUNNER_TEMP/git-source" rev-parse HEAD)" = 03b41523c576f26ad34085378717a0c1b287470f
"$G" -C "$RUNNER_TEMP/git-source" cat-file -t HEAD | grep -qx commit
"$G" -C "$RUNNER_TEMP/git-source" ls-files -- COPYING | grep -qx COPYING
"$G" -C "$RUNNER_TEMP/git-source" merge-base --is-ancestor HEAD HEAD
test -z "$("$G" -C "$RUNNER_TEMP/git-source" diff --name-only HEAD HEAD)"
mkdir "$RUNNER_TEMP/git-fixture"
"$G" -C "$RUNNER_TEMP/git-fixture" init -q --template=""
printf 'fixture\n' >"$RUNNER_TEMP/git-fixture/file"
"$G" -C "$RUNNER_TEMP/git-fixture" add file
"$G" -C "$RUNNER_TEMP/git-fixture" -c user.name=Fixture -c user.email=fixture@example.invalid -c maintenance.auto=false -c gc.auto=0 commit -qm fixture
test -z "$("$G" -C "$RUNNER_TEMP/git-fixture" status --porcelain --untracked-files=all)"
"$G" -C "$RUNNER_TEMP/git-fixture" rev-parse 'HEAD^{tree}'
"$G" -C "$RUNNER_TEMP/git-fixture" archive --format=zip --output="$RUNNER_TEMP/fixture.zip" HEAD -- file
test -s "$RUNNER_TEMP/fixture.zip"
/usr/bin/codesign --verify --strict "$G"
test "$(/usr/bin/otool -L "$G" | tail -n +2 | grep -Ev '^[[:space:]]+(/usr/lib/|/System/Library/)' | wc -l | tr -d ' ')" = 0
echo MAC_GIT_PRIVATE=PASS EXACT_PATH_EXEC_PATH SOURCE_TAG_COMMIT_PIN OFFLINE_BUILTINS ARM64 NO_GLOBAL_INSTALL RELEASE_SIGNATURE_PENDING
