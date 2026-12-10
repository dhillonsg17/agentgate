# Records docs/demo.gif from scripts/demo.sh. Run: make gif
Output docs/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1400
Set Height 900
Set Padding 24
Set TypingSpeed 45ms
Set Theme "Catppuccin Mocha"

Hide
Type "export PS1='$ ' PAUSE=2.2 PORT=7798 && make -s build && clear"
Enter
Sleep 3s
Show

Type "./scripts/demo.sh"
Sleep 600ms
Enter
Sleep 32s
