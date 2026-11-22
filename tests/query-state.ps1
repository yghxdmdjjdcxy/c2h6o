param(
    [string]$PipeName = 'C2H6OControl',
    [string]$Command = 'get_state'
)

$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', $PipeName, [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(3000)
$writer = New-Object System.IO.StreamWriter($pipe)
$writer.AutoFlush = $true
$writer.WriteLine('{"cmd":"' + $Command + '"}')
$reader = New-Object System.IO.StreamReader($pipe)
$json = $reader.ReadLine()
$pipe.Dispose()
$json
