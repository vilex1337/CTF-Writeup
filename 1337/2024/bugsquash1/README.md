# bugsquash1

**1337UP LIVE CTF, 2024** · reversing · Unity game, .NET, AES

## Challenge
A Windows game made with Unity 2022.3. The player moves around the screen and gets one point for every bug it
touches. The flag is on a win screen that never appears in normal play.

## Analysis
The game logic is C# code in `Bug Hunting_Data/Managed/Assembly-CSharp.dll`. Touching a bug calls
`GameManager.IncreaseScore()` (from the IL, simplified):

```c
score = score + 1;
scoreText.text = "Score: " + score;
CheckWinCondition();       // does nothing unless score == -1337
```

The score starts at 0 and only goes up, so playing does not lead to -1337. When the check passes, the game:

1. reads a 32-byte AES key from `StreamingAssets/MeshText/win.key`,
2. builds the IV from 16 bytes stored in the DLL, each XORed with `0x42`,
3. decrypts `StreamingAssets/MeshText/win.enc` (AES-256-CBC) into a PNG and shows it.

The key, the IV and the encrypted image all ship with the game.

## Solution
No solve script was kept for this challenge. The game files in this folder are the original ones, not patched.
