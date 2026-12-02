// ReCoF (B563): achievements, the server's half (rc_achieve.cpp, docs/achievements.md)

#ifndef RC_ACHIEVE_H
#define RC_ACHIEVE_H

class CBaseEntity;
class CBasePlayer;

// CBasePlayer::m_iRcAchieve, saved with the game and carried by Cry of Fear's co-op level changes
#define RC_ACH_CHEATED	1	// cheats were on in this game: it earns nothing more
#define RC_ACH_LOBBY	2	// the player was there when Cry of Fear's co-op campaign or Manhunt started

extern int gmsgRcAchieve;

void RcAchieve_Think( CBasePlayer *pPlayer );	// CBasePlayer::PostThink: the cheats' mark
void RcAchieve_Chapter( CBaseEntity *pCard );	// CCofChapter::Use
void RcAchieve_Boss( CBaseEntity *pBoss );		// the bosses' Killed
void RcAchieve_Strangle( void );				// CCoFStrangle::StrangleThink, Sick Simon's end
void RcAchieve_Trigger( CBaseEntity *pTrigger );	// CTriggerMultiple::ActivateMultiTrigger
void RcAchieve_EndingDoor( void );				// CInterDoor::EndSequence, c_village3's ending door
void RcAchieve_Unlock( CBaseEntity *pButton, const char *pszItem, CBaseEntity *pUser );	// CBaseButton::UnlockDoor
void RcAchieve_Ending( CBasePlayer *pPlayer, int iFlag );	// CCoFEnding::Use
void RcAchieve_No( CBaseEntity *pQuestion );	// CCofYesNo::NoActivate
void RcAchieve_Credits( CBasePlayer *pPlayer, int ending, int grade, int minutes, bool bEnd );	// CCoFCredits::Use
void RcAchieve_DoctorEnd( CBasePlayer *pPlayer );	// CCoFStats::Use
void RcAchieve_LobbyStart( void );				// CCoFLobbyStart::Use
void RcAchieve_CoopEnd( CBasePlayer *pPlayer );	// CCoFCoopStats::Use
void RcAchieve_Dave( CBasePlayer *pPlayer );	// CDaveBensonPhillips::MyTouch
void RcAchieve_Phone( CBasePlayer *pPlayer );	// CBasePlayer::PhoneNumber, 911 or 112
void RcAchieve_CheckBrush( CBaseEntity *pBrush, CBasePlayer *pPlayer );	// CCheckBrush::Use
void RcAchieve_Axe( CBasePlayer *pPlayer );		// CBasePlayerItem::AttachToPlayer

#endif
