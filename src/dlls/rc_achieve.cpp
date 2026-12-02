// ReCoF (B563): achievements, the server's half (docs/achievements.md). The game's moments call RcAchieve_* (below,
// declared in rc_achieve.h); each checks the map, so a custom campaign with the same entities earns nothing, and the
// rules, then sends RcAchieve to the player alone: client.dll (src/cl_dll/rc_achieve.cpp) keeps it in the player's
// signed file and shows it. The rules:
// - the game started from New Game: playerstats.started_from_the_beginning, set by cof_begingame as the game's own
//   unlockables need it (c_nightmare, and c_doc_city for the Doctor's Story); Cry of Fear's own co-op campaign and
//   Manhunt never set it, so for them a player who was there when the lobby started the game (RC_ACH_LOBBY) counts
// - no cheats in that game (RC_ACH_CHEATED, saved with it): sv_cheats on, or the map or save loaded with cheats
//   allowed (g_flWeaponCheat, which mirrors the engine's allow_cheats, so god, noclip and notarget), noclip, or god
//   outside the ladders' climb
// - in co-op, a player who joined after New Game earns the moments (RcAchSend bRun false: chapters, bosses, chases,
//   choices, secrets) but not the whole game's (bRun true: endings, other stories, challenges)

#include "extdll.h"
#include "util.h"
#include "cbase.h"
#include "player.h"
#include "rc_achieve.h"
#include <string.h>
#include <ctype.h>

extern float g_flWeaponCheat;

int gmsgRcAchieve = 0;	// LinkUserMessages, player.cpp

static bool RcAchMap( const char *pszMap )
{
	const char *a = STRING( gpGlobals->mapname ), *b = pszMap;
	for ( ; *a && *b; a++, b++ )
	{
		if ( tolower( (unsigned char)*a ) != tolower( (unsigned char)*b ) )
			return false;
	}
	return !*a && !*b;
}

// the main story's maps (every map reachable from c_intro) and the Doctor's Story's
static const char *s_pszRcAchStory[] =
{
	"c_intro", "c_nightmare", "c_start", "c_start2", "c_apartment1", "c_apartment2", "c_apartment3", "c_apartment4",
	"c_apartment5", "c_apartmentsick", "c_apartment3sick", "c_apartment4sick", "c_down", "c_avlopp", "c_basement",
	"c_sewer", "c_sewer2", "c_sewer3", "c_city", "c_city2", "c_park", "c_park2", "c_park3", "c_roofs", "c_roofs2",
	"c_buscity", "c_buscity2", "c_stad", "c_hamn", "c_hamn2", "c_hamn3", "c_college1", "c_college1dark", "c_college2",
	"c_subway1st1", "c_subtunnel1", "c_subtunnel2", "c_subway2st1", "c_subway2st2", "c_subway2st3", "c_subwaysick1",
	"c_subwaysick2", "c_trainscene", "c_trainride", "c_trainride2", "c_broscene", "c_bridge", "c_forest1", "c_forest2",
	"c_forest3", "c_forest4", "c_forest5", "c_forest6", "c_forest7", "c_asylum1", "c_asylum2", "c_asylumb",
	"c_asylum1dark", "c_asylum2dark", "c_attic", "c_asylum1day", "c_forestday", "c_lake", "c_fsewer1", "c_village1",
	"c_village2", "c_village3", "c_ending1", "c_ending1b", "c_ending1c", "c_ending2", "c_ending2b", "c_ending2c",
	"c_ending3", "c_ending3b", "c_ending3c", "c_ending4", "c_ending4b", "c_ending5", "c_ending5b", "c_ending5c",
	"c_doc_city", "c_doc_sewer3", "c_doc_sewer2", "c_doc_sewer", "c_doc_basement", "c_doc_appark",
	"c_doc_apartment4sick", "c_doc_apartment3sick", "c_doc_ending",
};

static bool RcAchStoryMap( void )
{
	for ( int i = 0; i < (int)( sizeof( s_pszRcAchStory ) / sizeof( s_pszRcAchStory[0] ) ); i++ )
	{
		if ( RcAchMap( s_pszRcAchStory[i] ) )
			return true;
	}
	return false;
}

// a player in the game with a client behind the slot (rc_coop.cpp: fuser4 1 is a player who left; after a load a
// saved player's slot has no client until it comes back, and a message to it would stop the engine, B451)
static bool RcAchPresent( CBaseEntity *pEnt )
{
	if ( !pEnt || !pEnt->IsPlayer() || pEnt->pev->fuser4 != 0 || ( pEnt->pev->flags & FL_FAKECLIENT ) )
		return false;
	char *pszInfo = g_engfuncs.pfnGetInfoKeyBuffer( pEnt->edict() );
	return pszInfo && pszInfo[0];
}

void RcAchieve_Think( CBasePlayer *pPlayer )
{
	if ( pPlayer->m_iRcAchieve & RC_ACH_CHEATED )
		return;
	static cvar_t *s_pCheats = NULL;
	if ( !s_pCheats )
		s_pCheats = CVAR_GET_POINTER( "sv_cheats" );
	// the ladder's climb sets god mode with the climb camera, frozen and out of sight (PostThink's B096 test)
	bool bLadder = pPlayer->pDeathScene && ( pPlayer->pev->flags & FL_FROZEN ) && ( pPlayer->pev->flags & FL_NOTARGET );
	if ( ( s_pCheats && s_pCheats->value != 0 ) || g_flWeaponCheat != 0 || pPlayer->pev->movetype == MOVETYPE_NOCLIP ||
		( ( pPlayer->pev->flags & FL_GODMODE ) && !bLadder ) )
	{
		pPlayer->m_iRcAchieve |= RC_ACH_CHEATED;
		ALERT( at_console, "ReCoF achievements: cheats are on, this game earns none\n" );
	}
}

static void RcAchSend( CBasePlayer *pPlayer, const char *pszId, bool bRun )
{
	if ( !gmsgRcAchieve || !RcAchPresent( pPlayer ) )
		return;
	RcAchieve_Think( pPlayer );
	if ( pPlayer->m_iRcAchieve & RC_ACH_CHEATED )
		return;
	bool bCoop = gpGlobals->maxClients > 1;
	bool bStarted = pPlayer->playerstats.started_from_the_beginning || ( pPlayer->m_iRcAchieve & RC_ACH_LOBBY );
	if ( !bStarted && ( bRun || !bCoop ) )
		return;
	int difficulty = pPlayer->playerstats.chosen_difficulty;
	MESSAGE_BEGIN( MSG_ONE, gmsgRcAchieve, NULL, pPlayer->pev );
		WRITE_STRING( pszId );
		WRITE_BYTE( difficulty >= 1 && difficulty <= 4 ? difficulty : 0 );
		WRITE_BYTE( bCoop ? 1 : 0 );
	MESSAGE_END();
}

// a moment every player there shares
static void RcAchAll( const char *pszId )
{
	for ( int i = 1; i <= gpGlobals->maxClients; i++ )
	{
		CBaseEntity *pEnt = UTIL_PlayerByIndex( i );
		if ( RcAchPresent( pEnt ) )
			RcAchSend( (CBasePlayer *)pEnt, pszId, false );
	}
}

static CBasePlayer *RcAchPlayer( CBaseEntity *pEnt )
{
	return pEnt && pEnt->IsPlayer() ? (CBasePlayer *)pEnt : NULL;
}

// the chapter cards: each one ends the chapter before it (the prologue has none, c_intro and c_nightmare)
void RcAchieve_Chapter( CBaseEntity *pCard )
{
	static const char *s_pszCards[][3] =
	{
		{ "c_start", "chapter", "story_0" }, { "c_basement", "chapterlils", "story_1" },
		{ "c_sewer3", "chapterheh", "story_2" }, { "c_park3", "chapterlehe", "story_3" },
		{ "c_subway2st1", "chapterx", "story_4" }, { "c_bridge", "chaptersss", "story_5" },
		{ "c_attic", "chapterss", "story_6" },
	};
	for ( int i = 0; i < (int)( sizeof( s_pszCards ) / sizeof( s_pszCards[0] ) ); i++ )
	{
		if ( RcAchMap( s_pszCards[i][0] ) && FStrEq( STRING( pCard->pev->targetname ), s_pszCards[i][1] ) )
			RcAchAll( s_pszCards[i][2] );
	}
}

void RcAchieve_Boss( CBaseEntity *pBoss )
{
	static const char *s_pszBosses[][3] =
	{
		{ "monster_bosschainsaw", "c_apartmentsick", "boss_sawer" }, { "monster_sewerboss", "c_sewer3", "boss_mace" },
		{ "monster_roofboss", "c_roofs2", "boss_carcass" }, { "monster_doctorboss", "c_attic", "boss_purnell" },
	};
	for ( int i = 0; i < (int)( sizeof( s_pszBosses ) / sizeof( s_pszBosses[0] ) ); i++ )
	{
		if ( FClassnameIs( pBoss->pev, s_pszBosses[i][0] ) && RcAchMap( s_pszBosses[i][1] ) )
			RcAchAll( s_pszBosses[i][2] );
	}
}

// Sick Simon's strangle fight, the end of endings 1 to 3
void RcAchieve_Strangle( void )
{
	if ( RcAchMap( "c_ending1c" ) || RcAchMap( "c_ending2c" ) || RcAchMap( "c_ending3c" ) )
		RcAchAll( "boss_simon" );
}

// c_city2: past the first Sawrunner (multimarend removes him); c_forest3: into the shack (endshit removes him)
void RcAchieve_Trigger( CBaseEntity *pTrigger )
{
	const char *pszTarget = STRING( pTrigger->pev->target );
	if ( RcAchMap( "c_city2" ) && FStrEq( pszTarget, "multimarend" ) )
		RcAchAll( "chase_sawrunner" );
	else if ( RcAchMap( "c_forest3" ) && FStrEq( pszTarget, "endshit" ) )
		RcAchAll( "knock_knock" );
}

// c_village3's door to the endings, which every ending passes: chapter 7 is over
void RcAchieve_EndingDoor( void )
{
	if ( RcAchMap( "c_village3" ) )
		RcAchAll( "story_7" );
}

// c_sewer2: the lighter on the cigarettes
void RcAchieve_Unlock( CBaseEntity *pButton, const char *pszItem, CBaseEntity *pUser )
{
	CBasePlayer *pPlayer = RcAchPlayer( pUser );
	if ( pPlayer && RcAchMap( "c_sewer2" ) && FStrEq( pszItem, "lighter" ) )
		RcAchSend( pPlayer, "smoke_break", false );
}

// cof_ending's flag 1, the P345 given to the doctor
void RcAchieve_Ending( CBasePlayer *pPlayer, int iFlag )
{
	if ( iFlag == 1 && RcAchMap( "c_asylum1" ) )
		RcAchSend( pPlayer, "give_gun", false );
}

// the doctor's question answered no: the gun kept
void RcAchieve_No( CBaseEntity *pQuestion )
{
	if ( RcAchMap( "c_asylum1" ) && FStrEq( STRING( pQuestion->pev->targetname ), "yesno" ) )
		RcAchAll( "keep_gun" );
}

// the end credits of an ending (cof_credits with spawnflags 2), inside their New Game test: the ending, its grade,
// its difficulty and time, and Simon's book in the game's own record of unlocks
void RcAchieve_Credits( CBasePlayer *pPlayer, int ending, int grade, int minutes, bool bEnd )
{
	static const char *s_pszMaps[6] = { NULL, "c_ending1c", "c_ending2c", "c_ending3c", "c_ending4b", "c_ending5c" };
	if ( !bEnd || pPlayer->playerstats.doctor_mode || ending < 1 || ending > 5 || !RcAchMap( s_pszMaps[ending] ) )
		return;
	char szId[16];
	sprintf( szId, "ending%d", ending );
	RcAchSend( pPlayer, szId, true );
	if ( pPlayer->playerstats.chosen_difficulty == 4 )
		RcAchSend( pPlayer, "nightmare", true );
	if ( grade == 1 )
		RcAchSend( pPlayer, "perfect_nightmare", true );
	if ( minutes <= 150 )
		RcAchSend( pPlayer, "under_the_clock", true );
	// the book's five pages: the first from finishing, the others found in the story (c_stad, c_forest3,
	// c_subtunnel1, c_bridge); the game writes them to its record at these credits, before this
	static const int s_iPages[5] = { 0x2000000, 0x4000000, 0x8000000, 0x10000000, 0x20000000 };
	bool bBook = true;
	for ( int i = 0; i < 5 && bBook; i++ )
		bBook = pPlayer->CheckingEndingOrUnlockables( s_iPages[i], false, false ) != 0;
	if ( bBook )
		RcAchSend( pPlayer, "unfinished_book", true );
}

// the Doctor's Story's statistics at its end
void RcAchieve_DoctorEnd( CBasePlayer *pPlayer )
{
	if ( pPlayer && RcAchMap( "c_doc_ending" ) && pPlayer->playerstats.doctor_mode )
		RcAchSend( pPlayer, "doctor_story", true );
}

// Cry of Fear's co-op campaign and Manhunt start from their lobby: the players there start the game, as a New Game
void RcAchieve_LobbyStart( void )
{
	for ( int i = 1; i <= gpGlobals->maxClients; i++ )
	{
		CBaseEntity *pEnt = UTIL_PlayerByIndex( i );
		if ( pEnt && pEnt->IsPlayer() )
			( (CBasePlayer *)pEnt )->m_iRcAchieve = RC_ACH_LOBBY;
	}
}

// their statistics at the end
void RcAchieve_CoopEnd( CBasePlayer *pPlayer )
{
	if ( RcAchMap( "c_cof_coopend" ) )
		RcAchSend( pPlayer, "coop_campaign", true );
	else if ( RcAchMap( "c_cof_cabin" ) )
		RcAchSend( pPlayer, "manhunt", true );
}

// the hundredth press of Use on him (c_start)
void RcAchieve_Dave( CBasePlayer *pPlayer )
{
	if ( RcAchMap( "c_start" ) )
		RcAchSend( pPlayer, "dave", false );
}

void RcAchieve_Phone( CBasePlayer *pPlayer )
{
	if ( RcAchStoryMap() )
		RcAchSend( pPlayer, "emergency_call", false );
}

// c_city2's easter egg
void RcAchieve_CheckBrush( CBaseEntity *pBrush, CBasePlayer *pPlayer )
{
	if ( RcAchMap( "c_city2" ) && FStrEq( STRING( pBrush->pev->model ), "*236" ) )
		RcAchSend( pPlayer, "press_me", false );
}

// the axe in Heaven's nightmare (c_ending5b)
void RcAchieve_Axe( CBasePlayer *pPlayer )
{
	if ( RcAchMap( "c_ending5b" ) )
		RcAchSend( pPlayer, "axe_to_grind", false );
}
