# 릴리스 절차

## 버전과 변경 기록

배포하는 모든 변경에는 새 SemVer `x.x.x` 버전을 부여합니다. 호환성이 깨지는 변경은 주 버전, 호환되는 기능 추가는 부 버전, 호환되는 수정은 패치 버전을 올립니다. 배포 태그는 앞에 `v`를 붙인 `vx.x.x`를 사용합니다.

1. `Cargo.toml`의 `[package].version`, `plugin.json`과 `.claude-plugin/plugin.json`의 `version`을 같은 값으로 바꿉니다.
2. `cargo check`로 `Cargo.lock`의 패키지 버전을 갱신합니다. [CHANGELOG.md](CHANGELOG.md) 맨 위에 `## [x.x.x] - YYYY-MM-DD` 형식으로 배포 버전, 날짜, 사용자에게 영향을 주는 변경을 적습니다.
3. 배포할 파일을 선별해 스테이징합니다. `git status --short`와 `git diff --cached`로 대상을 확인합니다. 개인정보 검사는 Git 추적 파일을 읽으므로 새 배포 파일도 이 단계에 포함합니다.

## 검증과 태그

저장소 루트에서 다음 명령이 모두 성공해야 합니다.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
./target/release/chain-home --self-test
./target/release/chain-home static-audit . --allow-new-md
bash -n install.sh
bash -n scripts/pii-scan.sh
./scripts/pii-scan.sh
```

검증한 변경을 커밋하고 브랜치를 푸시합니다.

```sh
version=$(./target/release/chain-home --version | awk '{print $2}')
tag="v$version"
branch=$(git branch --show-current)
git commit -m "Release $tag"
git push origin "$branch"
```

배포할 커밋의 CI 통과를 확인합니다. 같은 커밋에서 이번 버전의 변경 기록을 주석 태그에 담아 푸시합니다.

```sh
notes=$(mktemp)
awk -v heading="[$version]" '
  /^## / { if (found) exit; found = ($2 == heading); next }
  found { print }
' CHANGELOG.md > "$notes"
grep -q '[^[:space:]]' "$notes" && git tag -a "$tag" -F "$notes" && git push origin "$tag"
```

## 게시와 확인

태그 푸시로 Release 워크플로가 시작됩니다. 태그와 매니페스트 버전이 일치하면 macOS와 GNU/Linux의 arm64 및 x86_64 바이너리, Windows x64 바이너리를 빌드합니다. 게시 작업은 압축 파일 5개를 모아 `SHA256SUMS.txt`를 생성하고, 변경 기록의 해당 버전을 릴리스 본문으로 게시합니다. `release.yml`은 릴리스 압축 파일, 바이너리, `SHA256SUMS.txt`에 대한 GitHub Actions 빌드 출처 증명(attestation)도 생성합니다. 같은 태그로 수동 실행하려면 `gh workflow run release.yml --ref "$tag"`를 사용합니다.

자동 게시가 중단되어 수동 게시가 필요한 경우, 해당 태그의 Release 실행이 종료되고 릴리스가 아직 생성되지 않았는지 확인합니다. 빌드 5개가 모두 성공한 실행의 ID를 `run_id`에 지정합니다. 다음은 GNU/Linux에서 검증한 태그의 주석을 릴리스 노트로 게시하는 명령입니다.

```sh
set -e
artifacts=$(mktemp -d)
dist=$(mktemp -d)
gh run download "$run_id" --pattern 'chain-home-*' --dir "$artifacts"
for target in aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
  cp "$artifacts/chain-home-$target/chain-home-$target.tar.gz" "$dist/"
done
cp "$artifacts/chain-home-x86_64-pc-windows-msvc/chain-home-x86_64-pc-windows-msvc.zip" "$dist/"
(cd "$dist" && sha256sum *.tar.gz *.zip > SHA256SUMS.txt && sha256sum --check SHA256SUMS.txt)
gh release create "$tag" "$dist"/* --verify-tag --title "$tag" --notes-from-tag
```

게시한 태그, 본문, 첨부 파일을 조회합니다. 변경 기록과 본문이 일치하고 압축 파일 5개와 체크섬 목록이 있는지 확인합니다. 게시된 파일을 새 디렉터리에 받아 다시 검사합니다.

```sh
gh release view "$tag" --json tagName,isDraft,body,assets,url
download=$(mktemp -d)
gh release download "$tag" --dir "$download"
(cd "$download" && sha256sum --check SHA256SUMS.txt)
```

macOS에서는 마지막 검사에 `shasum -a 256 -c SHA256SUMS.txt`를 사용할 수 있습니다. 빌드 출처는 `gh attestation verify <file> --repo conlabx1/chain-home-command`로 검증할 수 있습니다. [GitHub CLI 릴리스 생성 명령](https://cli.github.com/manual/gh_release_create)
