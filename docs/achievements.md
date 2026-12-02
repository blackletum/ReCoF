# Achievements

ReCoF's own achievements, kept by the player in a signed file that the game writes and the ReCoF Launcher reads. They are separate from Cry of Fear's unlockables, which work as before.

## Rules

- An achievement counts only in a game started from New Game (the game's own `playerstats.started_from_the_beginning`, set in c_nightmare and, for the Doctor's Story, in c_doc_city, as its unlockables need it). A save made before achievements existed counts if its game started from New Game. Cry of Fear's own co-op campaign and Manhunt never set it: there the players in the lobby when it starts the game count as starting from New Game.
- A game in which cheats were used never counts again, even after the cheats are turned off: `sv_cheats` on at any moment, a map or save loaded while cheats were allowed (the engine's god, noclip and notarget and the ReCoF practice commands all need that), noclip, or god mode outside a ladder's climb marks the game for good, and the mark goes into its saves.
- Demos never count.
- In story co-op each player earns their own, on their own computer. A player who joined after New Game earns the achievements of moments (chapters, bosses, chases, choices, secrets) but not those of the whole game (endings, other stories, challenges).
- Each moment is tied to its map of the main story (or the Doctor's Story, the co-op campaign, Manhunt), so a custom campaign with the same entities earns nothing.
- Nothing about achievements changes gameplay or timing.

## Who does what

- hl.dll decides: `src/dlls/rc_achieve.cpp`, called from each moment of the game (`RcAchieve_*` in `rc_achieve.h`), checks the map and the rules and sends the user message `RcAchieve` to the player: the id (string), the difficulty (byte, 1 Easy to 4 Nightmare, 0 when it does not apply) and flags (byte, 1 co-op). Moments everyone there shares (chapters, bosses, chases, the doctor's question) go to every player in the game.
- client.dll keeps the file: `src/cl_dll/rc_achieve.cpp` checks the id against the list, writes the file, shows the popup and the Achievements screen. It unlocks `all_endings` itself once the five endings are in the file.
- The ReCoF Launcher reads the same file and the same list and shows the Achievements page.

## Where each one is earned

- Story: the chapter cards (`cof_chapter`): story_0 at Chapter 1's (c_start), story_1 at Chapter 2's (c_basement), story_2 at c_sewer3's, story_3 at c_park3's, story_4 at c_subway2st1's, story_5 at c_bridge's, story_6 at c_attic's; story_7 at c_village3's door to the endings, which every ending passes (Chapter 8, "My life ends here", shows only on the way to endings 1 to 3). The prologue (c_intro, c_nightmare) has no card.
- Bosses: the deaths of Sawer (c_apartmentsick), the sewer boss (c_sewer3), Carcass (c_roofs2) and Doctor Purnell (c_attic); Sick Simon at the end of the strangle fight (c_ending1c to c_ending3c).
- Chases: c_city2's trigger that removes the first Sawrunner (multimarend); c_forest3's shack, the trigger inside that removes the Sawrunner (endshit).
- Choices: the doctor's question in c_asylum1, yes (`cof_ending` flag 1) or no.
- Endings, Nightmare, Perfect Nightmare (grade S), Under the Clock (150 minutes) and Unfinished Book (the five pages in the game's own record of unlocks): the end credits of each ending (c_ending1c, c_ending2c, c_ending3c, c_ending4b, c_ending5c).
- Other stories: the statistics at the end of the Doctor's Story (c_doc_ending), the co-op campaign (c_cof_coopend) and Manhunt (c_cof_cabin).
- Secrets: the 100th Use on Dave Benson Phillips (c_start), 911 or 112 on the phone (any story map), c_city2's easter egg, the lighter on the cigarettes (c_sewer2), the axe in c_ending5b.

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
