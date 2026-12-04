function Read-OperatorStatement {
    param([string]$ItemId, [string]$Summary)
    $lines = [System.Collections.Generic.List[string]]::new()
    [Console]::Error.WriteLine("[$ItemId] $Summary")
    [Console]::Error.WriteLine("담당자 진술을 입력하세요. 첫 줄 Enter로 건너뛰고 한 줄에 . 을 쓰면 마칩니다.")
    while ($true) {
        $line = [Console]::ReadLine()
        if ($null -eq $line) {
            $script:EvidenceInputEnded = $true
            break
        }
        if ($line -eq '.' -or ($lines.Count -eq 0 -and $line -eq '')) { break }
        $lines.Add($line)
    }
    return ($lines -join [Environment]::NewLine)
}
