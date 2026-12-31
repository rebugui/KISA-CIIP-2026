# results.sh가 판정 확정 후 호출하는 참고 출력 인터페이스
linux_reference() {
    source "$SCRIPT_DIR/lib/commercial_notes.sh" && commercial_notes Solaris "$@"
}
