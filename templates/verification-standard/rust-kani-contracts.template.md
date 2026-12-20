# Rust 정책 함수와 Kani 검증

1. 검증할 정책, 입력의 허용 범위, 반환값이 만족할 조건을 적는다. 파일 읽기와 명령 실행은 호출부에 둔다.
2. 순수 함수에 사후 조건을 넣고 경계값과 거부 사례를 단위 테스트로 확인한다.
3. 같은 모듈에서 입력을 기호 값으로 생성한다. 거부와 허용이 모두 가능한지 확인한다.

```rust
fn fits(used: usize, added: usize, limit: usize) -> bool {
    let out = used.checked_add(added).is_some_and(|n| n <= limit);
    debug_assert!(!out || used <= limit);
    out
}

#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn bounded_sum() {
        let used = kani::any();
        let added = kani::any();
        let limit = kani::any();
        let result = super::fits(used, added, limit);
        kani::assert(result == (used <= limit && added <= limit - used), "bounded sum");
    }
}
```

저장소 루트에서 `chain-home verify . --tool kani --strict`를 실행한다. 검사 수가 0이면 하네스 위치를 확인한다. 도구가 없으면 출력된 설치 안내를 따른다. 실패한 입력은 회귀 테스트로 남기고 정책이 바뀔 때 사후 조건도 검토한다.
