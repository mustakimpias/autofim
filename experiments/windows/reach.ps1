# Network diagnostic run inside the sandbox: which manager addresses are reachable?
$out = 'C:\lab_out\reach.txt'
ipconfig | Select-String 'IPv4|Gateway' | ForEach-Object { Add-Content $out $_.Line.Trim() }
foreach ($h in '172.28.208.1', '192.168.1.43') {
    foreach ($p in 1514, 1515) {
        $r = Test-NetConnection -ComputerName $h -Port $p -WarningAction SilentlyContinue
        Add-Content $out ("{0}:{1} tcp={2} ping={3}" -f $h, $p, $r.TcpTestSucceeded, $r.PingSucceeded)
    }
}
Add-Content $out 'REACH DONE'
