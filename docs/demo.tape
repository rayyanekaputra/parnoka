# render: vhs docs/demo.tape   (needs vhs + ttyd + ffmpeg)
Output docs/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1400
Set Height 920
Set Padding 20
Set Theme "Dracula"
Set TypingSpeed 40ms
Set PlaybackSpeed 1.0

# warm the venv off-camera so the run isn't slowed by uv
Hide
Type "uv sync -q && clear" Enter
Sleep 2s
Show

Type "uv run parnoka --no-save"
Sleep 400ms
Enter
Sleep 9s
Sleep 3s
