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
bash -n scripts/chain-home-updater.sh
python3 tests/updater.py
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

태그와 매니페스트 버전이 일치하면 Release 워크플로가 macOS와 GNU/Linux의 arm64 및 x86_64, Windows x64용 압축 파일 5개를 빌드합니다. Unix 압축 파일에는 `chain-home`만 담습니다. 라이선스 원문은 별도 파일로 첨부합니다.

게시 작업은 `plugin.json`, 두 스킬의 `SKILL.md`, `agents/diff-auditor.md`를 `chain-home-plugin-assets.tar.gz`로 묶고 압축 파일 6개의 `SHA256SUMS.txt`를 생성해 검산합니다. 워크플로는 실행 파일, 압축 파일, 체크섬 목록에 대한 빌드 출처 증명을 발급합니다.

게시가 중단되면 실패 원인을 확인한 뒤 동일 태그의 Release 워크플로를 다시 실행합니다. 로컬에서 체크섬을 다시 만들거나 파일만 수동으로 올리면 업데이터가 요구하는 워크플로와 태그의 출처 증명이 누락될 수 있습니다.

게시한 태그와 본문, 압축 파일 6개, 라이선스 원문, 체크섬 목록을 확인합니다. 새 디렉터리에 내려받아 체크섬과 해당 태그의 출처 증명을 확인합니다.

```sh
gh release view "$tag" --json tagName,isDraft,body,assets,url
download=$(mktemp -d)
gh release download "$tag" --dir "$download"
(cd "$download" && sha256sum --check SHA256SUMS.txt)
for file in "$download"/SHA256SUMS.txt "$download"/chain-home-*.tar.gz "$download"/chain-home-*.zip; do
  gh attestation verify "$file" --repo conlabx1/chain-home-command \
    --signer-workflow conlabx1/chain-home-command/.github/workflows/release.yml \
    --source-ref "refs/tags/$tag" --deny-self-hosted-runners
done
```

macOS에서는 `shasum -a 256 -c SHA256SUMS.txt`로 검산할 수 있습니다. 이전 버전의 플러그인이 있는 시험 환경에서 `scripts/chain-home-updater.sh --dry-run`을 실행해 압축 해제 후 실행 파일의 출처 증명과 자체 시험까지 확인합니다. [GitHub CLI 출처 증명 검증 옵션](https://cli.github.com/manual/gh_attestation_verify)
