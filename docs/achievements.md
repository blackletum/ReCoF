# Achievements

ReCoF's own achievements, kept by the player in a signed file that the game writes and the ReCoF Launcher reads. They are separate from Cry of Fear's unlockables, which work as before.

## Rules

- An achievement counts only in a game started from New Game (the game's own `playerstats.started_from_the_beginning`, as its unlockables). A save made before achievements existed counts if its game started from New Game.
- A game in which cheats were used never counts again, even after the cheats are turned off: `sv_cheats` on, god, noclip, notarget or any ReCoF practice command (they all need `sv_cheats`) marks the game for good, and the mark goes into its saves.
- Demos never count.
- In story co-op each player earns their own, on their own computer. A player who joined after New Game earns the achievements of moments (chapters, bosses, chases, choices, secrets) but not those of the whole game (endings, other stories, challenges).
- Nothing about achievements changes gameplay or timing.

## Who does what

- hl.dll decides: `src/dlls/rc_achieve.cpp`, `RcAchieve( pPlayer, id )`, checks the rules and sends the user message `RcAchieve` to that player only: the id (string), the difficulty (byte, 1 Easy to 4 Nightmare, 0 when it does not apply) and flags (byte, 1 co-op).
- client.dll keeps the file: `src/cl_dll/rc_achieve.cpp` checks the id against the list, writes the file, shows the popup and the Achievements screen. It unlocks `all_endings` itself once the five endings are in the file.
- The ReCoF Launcher reads the same file and the same list and shows the Achievements page.

## The list

`recof-achievements.json`, next to `cof.exe` (from `tools/dist_extra`, in the signed release like the other files). Both the game and the launcher read it, so new achievements come with a game update. Readers ignore fields they do not know.

```json
{
  "version": 1,
  "categories": [ { "id": "story", "name": "Story", "icon": "book" } ],
  "achievements": [
    { "id": "story_0", "category": "story", "name": "Wrong Place, Wrong Time", "description": "Finish the prologue.", "hidden": false }
  ]
}
```

- `hidden`: name and description show as "Hidden achievement" and "???" until it is unlocked.
- A description of `???` stays unknown after it is unlocked too (Press Me).
- `icon` is one word that each program maps to its own picture; an unknown word gets a trophy.

## The file

`%APPDATA%\ReCoF\achievements\<steamid64>.dat`, one per Steam account, shared by every ReCoF copy on the computer. The Steam ID is the 64-bit one in decimal (`7656119...`).

The file is one line of ASCII:

```
RCA1.<payload>.<signature>
```

- `payload`: standard base64 (with padding) of the UTF-8 JSON below.
- `signature`: standard base64 of HMAC-SHA256( key, `"ReCoF achievements v1\n" + <steamid64 in decimal, from the file name> + "\n" + <the payload's JSON bytes> )`.

```json
{"version":1,"steamid":"76561197960287930","unlocked":[{"id":"story_0","time":1764700000,"build":"0.2.4-beta.4","difficulty":2,"coop":false}]}
```

- `time`: Unix seconds, UTC. `build`: the ReCoF version that wrote it. `difficulty`: 0 to 4 as above. `coop`: earned in a co-op game.
- An id that is not in the list is kept and shown by nobody, so a newer game's achievements survive an older game.

A file whose signature does not match was changed by hand (or copied from another account): its achievements do not count. The launcher shows it as modified. The game sets it aside as `<steamid64>.dat.bad` and goes on from `<steamid64>.dat.bak` when that one is valid, or from nothing.

Writes go to `<steamid64>.dat.tmp` first; the old file becomes `<steamid64>.dat.bak` and the new one takes its name, so a crash never leaves half a file.

## The key

32 random bytes, kept out of every repository: `ReCoF-Launcher/keys/achievements.key` (64 hex digits) on the release machine, and the secret `RECOF_ACHIEVEMENT_KEY` (the same hex) for the launcher's release build. `tools/build.py` writes it into `build/gen/rc_achieve_key.h` for client.dll; `tools/make_release.py` refuses a client.dll built without it.

A build without the key (anyone building from source) is unofficial: it signs with a public test key, writes `<steamid64>.dev.dat` instead, and never touches the real file. The launcher ignores `.dev.dat` files. Only unofficial builds have the test command `rc_achieve_test <id>`.

Whoever takes the key out of client.dll or the launcher can still sign a file. The signature is there so the file cannot be edited by hand, not against reverse engineering.
