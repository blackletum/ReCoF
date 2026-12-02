// ReCoF (B562): achievements, the client's half (docs/achievements.md). hl.dll decides when a player earns one
// (src/dlls/rc_achieve.cpp) and sends RcAchieve to that player alone; this keeps them in the player's signed file,
// %APPDATA%\ReCoF\achievements\<steamid64>.dat, which the ReCoF Launcher reads too, and shows a popup. The list of
// achievements (names, descriptions, categories, the hidden ones) is recof-achievements.json next to cof.exe.
// The file is RCA1.<payload>.<signature>: the payload is the JSON in base64, the signature HMAC-SHA256 over the
// Steam ID and the JSON, so a file changed by hand (or another account's) does not count. The key comes from
// build/gen/rc_achieve_key.h, which tools/build.py writes from outside the repository; a build without it is
// unofficial: it signs with a public test key and keeps its own <steamid64>.dev.dat, never the real file.

// rapidjson before windows.h, whose GetObject macro it does not want
#include "rapidjson/document.h"

#include "hud.h"
#include "cl_util.h"
#include "parsemsg.h"
#include "demo_api.h"
#include "vgui_TeamFortressViewport.h"
#include "rc_ui.h"
#include "GameMenu_guess.h"
#include "rc_vgui1.h"
#include "..\game_shared\vgui_loadtga.h"
#include "rc_steamnet.h"
#include "rc_client.h"
#include "rc_version.h"
#include "rc_achieve_key.h"	// build/gen, tools/build.py
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <windows.h>
#include <shlobj.h>

#define RC_ACH_MAGIC		"RCA1"
#define RC_ACH_DOMAIN		"ReCoF achievements v1\n"
#define RC_ACH_MAX_FILE		( 1 << 20 )
#define RC_ACH_MAX_GOT		256
#define RC_ACH_MAX_DEF		128
#define RC_ACH_MAX_CAT		16
#define RC_ACH_SHOW_MS		5000
#define RC_ACH_FADE_MS		400

#if !RC_ACHIEVE_OFFICIAL
// tools/make_release.py refuses a client.dll that carries this text
static const char s_szRcAchUnofficial[] = "RCA-UNOFFICIAL-BUILD";
#endif

//-----------------------------------------------------------------------------
// SHA-256 and HMAC (FIPS 180-4, RFC 2104), small and portable for the Linux build to come
//-----------------------------------------------------------------------------
struct RcSha256_t
{
	unsigned int h[8];
	unsigned char buf[64];
	unsigned int n;
	unsigned long long bits;
};

static const unsigned int s_RcShaK[64] =
{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define RC_ROR( x, n ) ( ( (x) >> (n) ) | ( (x) << ( 32 - (n) ) ) )

static void RcShaBlock( RcSha256_t *s, const unsigned char *p )
{
	unsigned int w[64];
	int i;
	for ( i = 0; i < 16; i++ )
		w[i] = ( (unsigned int)p[i * 4] << 24 ) | ( (unsigned int)p[i * 4 + 1] << 16 ) | ( (unsigned int)p[i * 4 + 2] << 8 ) | p[i * 4 + 3];
	for ( ; i < 64; i++ )
	{
		unsigned int s0 = RC_ROR( w[i - 15], 7 ) ^ RC_ROR( w[i - 15], 18 ) ^ ( w[i - 15] >> 3 );
		unsigned int s1 = RC_ROR( w[i - 2], 17 ) ^ RC_ROR( w[i - 2], 19 ) ^ ( w[i - 2] >> 10 );
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	unsigned int a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
	for ( i = 0; i < 64; i++ )
	{
		unsigned int t1 = h + ( RC_ROR( e, 6 ) ^ RC_ROR( e, 11 ) ^ RC_ROR( e, 25 ) ) + ( ( e & f ) ^ ( ~e & g ) ) + s_RcShaK[i] + w[i];
		unsigned int t2 = ( RC_ROR( a, 2 ) ^ RC_ROR( a, 13 ) ^ RC_ROR( a, 22 ) ) + ( ( a & b ) ^ ( a & c ) ^ ( b & c ) );
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	s->h[0] += a;
	s->h[1] += b;
	s->h[2] += c;
	s->h[3] += d;
	s->h[4] += e;
	s->h[5] += f;
	s->h[6] += g;
	s->h[7] += h;
}

static void RcShaInit( RcSha256_t *s )
{
	static const unsigned int h0[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
	memcpy( s->h, h0, sizeof( h0 ) );
	s->n = 0;
	s->bits = 0;
}

static void RcShaUpdate( RcSha256_t *s, const void *data, size_t len )
{
	const unsigned char *p = (const unsigned char *)data;
	s->bits += (unsigned long long)len * 8;
	while ( len-- )
	{
		s->buf[s->n++] = *p++;
		if ( s->n == 64 )
		{
			RcShaBlock( s, s->buf );
			s->n = 0;
		}
	}
}

static void RcShaFinal( RcSha256_t *s, unsigned char out[32] )
{
	unsigned long long bits = s->bits;
	unsigned char pad = 0x80, zero = 0, len[8];
	RcShaUpdate( s, &pad, 1 );
	while ( s->n != 56 )
		RcShaUpdate( s, &zero, 1 );
	for ( int i = 0; i < 8; i++ )
		len[i] = (unsigned char)( bits >> ( 56 - i * 8 ) );
	RcShaUpdate( s, len, 8 );
	for ( int i = 0; i < 8; i++ )
	{
		out[i * 4] = (unsigned char)( s->h[i] >> 24 );
		out[i * 4 + 1] = (unsigned char)( s->h[i] >> 16 );
		out[i * 4 + 2] = (unsigned char)( s->h[i] >> 8 );
		out[i * 4 + 3] = (unsigned char)s->h[i];
	}
}

// HMAC-SHA256 of the domain line, the Steam ID in decimal, a newline and the payload's JSON
static void RcAchSign( const char *pszSteamId, const char *pszJson, int len, unsigned char out[32] )
{
	unsigned char key[32], pad[64], inner[32];
	for ( int i = 0; i < 32; i++ )
		key[i] = s_RcAchKeyMasked[i] ^ s_RcAchKeyMask[i];

	RcSha256_t s;
	memset( pad, 0x36, sizeof( pad ) );
	for ( int i = 0; i < 32; i++ )
		pad[i] ^= key[i];
	RcShaInit( &s );
	RcShaUpdate( &s, pad, 64 );
	RcShaUpdate( &s, RC_ACH_DOMAIN, strlen( RC_ACH_DOMAIN ) );
	RcShaUpdate( &s, pszSteamId, strlen( pszSteamId ) );
	RcShaUpdate( &s, "\n", 1 );
	RcShaUpdate( &s, pszJson, len );
	RcShaFinal( &s, inner );

	memset( pad, 0x5c, sizeof( pad ) );
	for ( int i = 0; i < 32; i++ )
		pad[i] ^= key[i];
	RcShaInit( &s );
	RcShaUpdate( &s, pad, 64 );
	RcShaUpdate( &s, inner, 32 );
	RcShaFinal( &s, out );
	SecureZeroMemory( key, sizeof( key ) );
	SecureZeroMemory( pad, sizeof( pad ) );
}

//-----------------------------------------------------------------------------
// base64 (RFC 4648, with padding)
//-----------------------------------------------------------------------------
static const char s_szRcB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// out holds 4 * ( ( len + 2 ) / 3 ) + 1 bytes
static void RcB64Encode( const unsigned char *in, int len, char *out )
{
	int o = 0;
	for ( int i = 0; i < len; i += 3 )
	{
		unsigned int v = in[i] << 16;
		if ( i + 1 < len )
			v |= in[i + 1] << 8;
		if ( i + 2 < len )
			v |= in[i + 2];
		out[o++] = s_szRcB64[( v >> 18 ) & 63];
		out[o++] = s_szRcB64[( v >> 12 ) & 63];
		out[o++] = i + 1 < len ? s_szRcB64[( v >> 6 ) & 63] : '=';
		out[o++] = i + 2 < len ? s_szRcB64[v & 63] : '=';
	}
	out[o] = 0;
}

static int RcB64Value( char c )
{
	const char *p = c ? strchr( s_szRcB64, c ) : NULL;
	return p ? (int)( p - s_szRcB64 ) : -1;
}

// the decoded length, or -1 for anything that is not strict base64
static int RcB64Decode( const char *in, int len, unsigned char *out, int max )
{
	if ( len <= 0 || len % 4 )
		return -1;
	int o = 0;
	for ( int i = 0; i < len; i += 4 )
	{
		int v[4], pads = 0;
		for ( int j = 0; j < 4; j++ )
		{
			if ( in[i + j] == '=' && i + 4 == len && j >= 2 )
			{
				v[j] = 0;
				pads++;
				continue;
			}
			if ( pads )
				return -1;
			v[j] = RcB64Value( in[i + j] );
			if ( v[j] < 0 )
				return -1;
		}
		unsigned int n = ( v[0] << 18 ) | ( v[1] << 12 ) | ( v[2] << 6 ) | v[3];
		int bytes = 3 - pads;
		if ( o + bytes > max )
			return -1;
		out[o++] = (unsigned char)( n >> 16 );
		if ( bytes > 1 )
			out[o++] = (unsigned char)( n >> 8 );
		if ( bytes > 2 )
			out[o++] = (unsigned char)n;
	}
	return o;
}

//-----------------------------------------------------------------------------
// the list (recof-achievements.json next to cof.exe)
//-----------------------------------------------------------------------------
struct RcAchCat_t
{
	char id[24];
	char name[48];
};

struct RcAchDef_t
{
	char id[48];
	char name[64];
	char desc[128];
	int cat;		// index into s_RcCat, -1 for none
	bool hidden;
};

static RcAchCat_t s_RcCat[RC_ACH_MAX_CAT];
static int s_nRcCat;
static RcAchDef_t s_RcDef[RC_ACH_MAX_DEF];
static int s_nRcDef;

static void RcAchCopy( char *dst, int size, const rapidjson::Value &obj, const char *key )
{
	dst[0] = 0;
	rapidjson::Value::ConstMemberIterator it = obj.FindMember( key );
	if ( it == obj.MemberEnd() || !it->value.IsString() )
		return;
	strncpy( dst, it->value.GetString(), size - 1 );
	dst[size - 1] = 0;
}

static void RcAchExeDir( char *dir, int len )
{
	GetModuleFileNameA( NULL, dir, len );
	dir[len - 1] = 0;
	char *pszSlash = strrchr( dir, '\\' );
	if ( pszSlash )
		*pszSlash = 0;
}

static char *RcAchReadAll( const char *path, int *pLen )
{
	FILE *f = fopen( path, "rb" );
	if ( !f )
		return NULL;
	fseek( f, 0, SEEK_END );
	long n = ftell( f );
	fseek( f, 0, SEEK_SET );
	if ( n < 0 || n > RC_ACH_MAX_FILE )
	{
		fclose( f );
		return NULL;
	}
	char *p = (char *)malloc( n + 1 );
	if ( p && fread( p, 1, n, f ) != (size_t)n )
	{
		free( p );
		p = NULL;
	}
	fclose( f );
	if ( !p )
		return NULL;
	p[n] = 0;
	if ( pLen )
		*pLen = (int)n;
	return p;
}

static void RcAchLoadList( void )
{
	char path[MAX_PATH];
	RcAchExeDir( path, sizeof( path ) );
	strncat( path, "\\recof-achievements.json", sizeof( path ) - strlen( path ) - 1 );
	s_nRcCat = s_nRcDef = 0;
	char *text = RcAchReadAll( path, NULL );
	if ( !text )
	{
		gEngfuncs.Con_DPrintf( "ReCoF achievements: no recof-achievements.json next to cof.exe\n" );
		return;
	}
	rapidjson::Document doc;
	doc.Parse( text );
	free( text );
	if ( doc.HasParseError() || !doc.IsObject() )
	{
		gEngfuncs.Con_Printf( "ReCoF achievements: recof-achievements.json could not be read\n" );
		return;
	}
	rapidjson::Value::ConstMemberIterator cats = doc.FindMember( "categories" );
	if ( cats != doc.MemberEnd() && cats->value.IsArray() )
	{
		for ( rapidjson::SizeType i = 0; i < cats->value.Size() && s_nRcCat < RC_ACH_MAX_CAT; i++ )
		{
			const rapidjson::Value &c = cats->value[i];
			if ( !c.IsObject() )
				continue;
			RcAchCopy( s_RcCat[s_nRcCat].id, sizeof( s_RcCat[0].id ), c, "id" );
			RcAchCopy( s_RcCat[s_nRcCat].name, sizeof( s_RcCat[0].name ), c, "name" );
			if ( s_RcCat[s_nRcCat].id[0] )
				s_nRcCat++;
		}
	}
	rapidjson::Value::ConstMemberIterator list = doc.FindMember( "achievements" );
	if ( list == doc.MemberEnd() || !list->value.IsArray() )
		return;
	for ( rapidjson::SizeType i = 0; i < list->value.Size() && s_nRcDef < RC_ACH_MAX_DEF; i++ )
	{
		const rapidjson::Value &a = list->value[i];
		if ( !a.IsObject() )
			continue;
		RcAchDef_t &d = s_RcDef[s_nRcDef];
		char cat[24];
		RcAchCopy( d.id, sizeof( d.id ), a, "id" );
		RcAchCopy( d.name, sizeof( d.name ), a, "name" );
		RcAchCopy( d.desc, sizeof( d.desc ), a, "description" );
		RcAchCopy( cat, sizeof( cat ), a, "category" );
		rapidjson::Value::ConstMemberIterator hidden = a.FindMember( "hidden" );
		d.hidden = hidden != a.MemberEnd() && hidden->value.IsBool() && hidden->value.GetBool();
		d.cat = -1;
		for ( int c = 0; c < s_nRcCat; c++ )
		{
			if ( !strcmp( s_RcCat[c].id, cat ) )
				d.cat = c;
		}
		if ( d.id[0] )
			s_nRcDef++;
	}
}

static const RcAchDef_t *RcAchFindDef( const char *id )
{
	for ( int i = 0; i < s_nRcDef; i++ )
	{
		if ( !strcmp( s_RcDef[i].id, id ) )
			return &s_RcDef[i];
	}
	return NULL;
}

//-----------------------------------------------------------------------------
// the player's file
//-----------------------------------------------------------------------------
struct RcAchGot_t
{
	char id[48];
	long long time;
	char build[32];
	int difficulty;
	bool coop;
};

enum
{
	RCACH_NONE,		// no file yet, or nothing read
	RCACH_OK,		// the file is signed
	RCACH_BAD,		// the file did not verify: set aside at the next write
};

static RcAchGot_t s_RcGot[RC_ACH_MAX_GOT];
static int s_nRcGot;
static unsigned long long s_ulRcSid;	// the account s_RcGot is of, 0 before it was read
static int s_iRcFile = RCACH_NONE;
static char s_szRcBase[MAX_PATH];	// the file's path without its extension

// letters, digits and . _ + - only: what the ids and versions use, so the JSON needs no escapes
static void RcAchClean( char *dst, int size, const char *src )
{
	int i = 0;
	for ( ; src[i] && i < size - 1; i++ )
	{
		char c = src[i];
		bool ok = ( c >= 'a' && c <= 'z' ) || ( c >= 'A' && c <= 'Z' ) || ( c >= '0' && c <= '9' ) || c == '.' || c == '_' || c == '+' || c == '-';
		dst[i] = ok ? c : '_';
	}
	dst[i] = 0;
}

// %APPDATA%\ReCoF\achievements\<steamid64> (made if missing); false without a folder
static bool RcAchBase( unsigned long long sid, char *out, int len, bool bCreate )
{
	char app[MAX_PATH];
	if ( FAILED( SHGetFolderPathA( NULL, CSIDL_APPDATA, NULL, 0, app ) ) )
		return false;
	char dir[MAX_PATH];
	_snprintf( dir, sizeof( dir ), "%s\\ReCoF", app );
	dir[sizeof( dir ) - 1] = 0;
	if ( bCreate )
		CreateDirectoryA( dir, NULL );
	strncat( dir, "\\achievements", sizeof( dir ) - strlen( dir ) - 1 );
	if ( bCreate )
		CreateDirectoryA( dir, NULL );
	_snprintf( out, len, "%s\\%llu%s", dir, sid, RC_ACHIEVE_OFFICIAL ? "" : ".dev" );
	out[len - 1] = 0;
	return true;
}

// the entries of a signed file into s_RcGot; false for a missing file, one that does not verify or bad JSON
static bool RcAchReadFile( const char *path, const char *pszSid )
{
	int len = 0;
	char *text = RcAchReadAll( path, &len );
	if ( !text )
		return false;
	while ( len > 0 && ( text[len - 1] == '\n' || text[len - 1] == '\r' || text[len - 1] == ' ' ) )
		text[--len] = 0;
	char *p1 = strchr( text, '.' );
	char *p2 = p1 ? strchr( p1 + 1, '.' ) : NULL;
	bool ok = p1 && p2 && p1 - text == (int)strlen( RC_ACH_MAGIC ) && !strncmp( text, RC_ACH_MAGIC, p1 - text ) && !strchr( p2 + 1, '.' );
	unsigned char *json = NULL, sig[33], mine[32];
	int jsonLen = -1;
	if ( ok )
	{
		json = (unsigned char *)malloc( len + 1 );
		jsonLen = json ? RcB64Decode( p1 + 1, (int)( p2 - p1 - 1 ), json, len ) : -1;
		ok = jsonLen > 0 && RcB64Decode( p2 + 1, (int)strlen( p2 + 1 ), sig, sizeof( sig ) ) == 32;
	}
	if ( ok )
	{
		json[jsonLen] = 0;
		RcAchSign( pszSid, (const char *)json, jsonLen, mine );
		unsigned char diff = 0;
		for ( int i = 0; i < 32; i++ )
			diff |= mine[i] ^ sig[i];
		ok = !diff;
	}
	free( text );
	if ( !ok )
	{
		free( json );
		return false;
	}

	rapidjson::Document doc;
	doc.Parse( (const char *)json );
	free( json );
	if ( doc.HasParseError() || !doc.IsObject() )
		return false;
	s_nRcGot = 0;
	rapidjson::Value::ConstMemberIterator list = doc.FindMember( "unlocked" );
	if ( list == doc.MemberEnd() || !list->value.IsArray() )
		return true;
	for ( rapidjson::SizeType i = 0; i < list->value.Size() && s_nRcGot < RC_ACH_MAX_GOT; i++ )
	{
		const rapidjson::Value &e = list->value[i];
		if ( !e.IsObject() )
			continue;
		RcAchGot_t &g = s_RcGot[s_nRcGot];
		char raw[48];
		RcAchCopy( raw, sizeof( raw ), e, "id" );
		RcAchClean( g.id, sizeof( g.id ), raw );
		RcAchCopy( raw, sizeof( raw ), e, "build" );
		RcAchClean( g.build, sizeof( g.build ), raw );
		rapidjson::Value::ConstMemberIterator m = e.FindMember( "time" );
		g.time = m != e.MemberEnd() && m->value.IsInt64() ? m->value.GetInt64() : 0;
		m = e.FindMember( "difficulty" );
		g.difficulty = m != e.MemberEnd() && m->value.IsInt() ? m->value.GetInt() : 0;
		m = e.FindMember( "coop" );
		g.coop = m != e.MemberEnd() && m->value.IsBool() && m->value.GetBool();
		if ( g.id[0] )
			s_nRcGot++;
	}
	return true;
}

// the account's file into s_RcGot (once per account); false without Steam
static bool RcAchLoad( void )
{
	unsigned long long sid = RcSteamNet_SelfId();
	if ( !sid )
		return false;
	if ( sid == s_ulRcSid )
		return true;
	if ( !RcAchBase( sid, s_szRcBase, sizeof( s_szRcBase ), false ) )
		return false;

	char sz[24], path[MAX_PATH];
	_snprintf( sz, sizeof( sz ), "%llu", sid );
	sz[sizeof( sz ) - 1] = 0;
	s_nRcGot = 0;
	s_ulRcSid = sid;
	_snprintf( path, sizeof( path ), "%s.dat", s_szRcBase );
	path[sizeof( path ) - 1] = 0;
	if ( RcAchReadFile( path, sz ) )
	{
		s_iRcFile = RCACH_OK;
		return true;
	}
	s_nRcGot = 0;
	bool bThere = GetFileAttributesA( path ) != INVALID_FILE_ATTRIBUTES;
	s_iRcFile = bThere ? RCACH_BAD : RCACH_NONE;
	_snprintf( path, sizeof( path ), "%s.dat.bak", s_szRcBase );
	path[sizeof( path ) - 1] = 0;
	if ( RcAchReadFile( path, sz ) )
		gEngfuncs.Con_Printf( "ReCoF achievements: %s, carrying on from the backup\n", bThere ? "the file was changed by hand" : "the file is missing" );
	else
	{
		s_nRcGot = 0;
		if ( bThere )
			gEngfuncs.Con_Printf( "ReCoF achievements: the file was changed by hand, its achievements do not count\n" );
	}
	return true;
}

// writes s_RcGot: the .tmp first, the old file becomes the .bak (a changed one the .bad), the .tmp the file
static bool RcAchSave( void )
{
	if ( !s_ulRcSid || !RcAchBase( s_ulRcSid, s_szRcBase, sizeof( s_szRcBase ), true ) )
		return false;
	char sz[24];
	_snprintf( sz, sizeof( sz ), "%llu", s_ulRcSid );
	sz[sizeof( sz ) - 1] = 0;

	int max = 128 + s_nRcGot * 200;
	char *json = (char *)malloc( max );
	if ( !json )
		return false;
	int n = _snprintf( json, max, "{\"version\":1,\"steamid\":\"%s\",\"unlocked\":[", sz );
	for ( int i = 0; i < s_nRcGot; i++ )
	{
		const RcAchGot_t &g = s_RcGot[i];
		n += _snprintf( json + n, max - n, "%s{\"id\":\"%s\",\"time\":%lld,\"build\":\"%s\",\"difficulty\":%d,\"coop\":%s}",
			i ? "," : "", g.id, g.time, g.build, g.difficulty, g.coop ? "true" : "false" );
	}
	n += _snprintf( json + n, max - n, "]}" );

	unsigned char sig[32];
	RcAchSign( sz, json, n, sig );
	char *line = (char *)malloc( 4 * ( ( n + 2 ) / 3 ) + 64 );
	if ( !line )
	{
		free( json );
		return false;
	}
	strcpy( line, RC_ACH_MAGIC "." );
	RcB64Encode( (const unsigned char *)json, n, line + strlen( line ) );
	strcat( line, "." );
	RcB64Encode( sig, 32, line + strlen( line ) );
	strcat( line, "\n" );
	free( json );

	char tmp[MAX_PATH], dat[MAX_PATH], old[MAX_PATH];
	_snprintf( tmp, sizeof( tmp ), "%s.dat.tmp", s_szRcBase );
	_snprintf( dat, sizeof( dat ), "%s.dat", s_szRcBase );
	_snprintf( old, sizeof( old ), "%s.dat.%s", s_szRcBase, s_iRcFile == RCACH_BAD ? "bad" : "bak" );
	tmp[sizeof( tmp ) - 1] = dat[sizeof( dat ) - 1] = old[sizeof( old ) - 1] = 0;
	FILE *f = fopen( tmp, "wb" );
	bool ok = f && fwrite( line, 1, strlen( line ), f ) == strlen( line );
	if ( f )
		ok = !fclose( f ) && ok;
	free( line );
	if ( ok )
	{
		if ( GetFileAttributesA( dat ) != INVALID_FILE_ATTRIBUTES )
			MoveFileExA( dat, old, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH );
		ok = MoveFileExA( tmp, dat, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH ) != 0;
	}
	if ( !ok )
	{
		DeleteFileA( tmp );
		gEngfuncs.Con_Printf( "ReCoF achievements: could not write %s\n", dat );
		return false;
	}
	s_iRcFile = RCACH_OK;
	return true;
}

static bool RcAchHas( const char *id )
{
	for ( int i = 0; i < s_nRcGot; i++ )
	{
		if ( !strcmp( s_RcGot[i].id, id ) )
			return true;
	}
	return false;
}

//-----------------------------------------------------------------------------
// the popup: top right, over everything, never in the mouse's way
//-----------------------------------------------------------------------------
#define RC_ACH_QUEUE	8

static char s_szRcQueue[RC_ACH_QUEUE][64];
static int s_iRcQueueHead, s_nRcQueue;
static DWORD s_dwRcShown;	// when the popup in front came up, 0 for none

class CRcAchToast : public vgui::Panel
{
public:
	CRcAchToast() : vgui::Panel( 0, 0, 10, 10 )
	{
		m_szName[0] = 0;
		m_flAlpha = 0;
		setBgColor( 0, 0, 0, 255 );
	}

	void SetRc( const char *name, float alpha )
	{
		strncpy( m_szName, name, sizeof( m_szName ) - 1 );
		m_szName[sizeof( m_szName ) - 1] = 0;
		m_flAlpha = alpha;

		int lw, lt, nw, nt;
		RcUiFont( RCF_LABEL )->getTextSize( "ACHIEVEMENT UNLOCKED", lw, lt );
		RcUiFont( RCF_BODY )->getTextSize( m_szName, nw, nt );
		int pad = RcUiS( 14 ), bar = RcUiS( 4 ) > 2 ? RcUiS( 4 ) : 2;
		int wide = ( lw > nw ? lw : nw ) + bar + pad * 2;
		if ( wide < RcUiS( 280 ) )
			wide = RcUiS( 280 );
		int tall = pad * 2 + lt + RcUiS( 4 ) + nt;
		int margin = RcUiS( 24 );
		setBounds( ScreenWidth - wide - margin, margin, wide, tall );
		repaint();
	}

	virtual bool isWithin( int x, int y ) { return false; }

	virtual void paintBackground()
	{
		int wide, tall;
		getSize( wide, tall );
		Fill( RCC_PANEL, 0, 0, wide, tall );
		Fill( RCC_BORDER, 0, 0, wide, 1 );
		Fill( RCC_BORDER, 0, tall - 1, wide, tall );
		Fill( RCC_BORDER, wide - 1, 0, wide, tall );
		Fill( RCC_ACCENT, 0, 0, RcUiS( 4 ) > 2 ? RcUiS( 4 ) : 2, tall );
	}

	virtual void paint()
	{
		int pad = RcUiS( 14 ), bar = RcUiS( 4 ) > 2 ? RcUiS( 4 ) : 2;
		int lw, lt;
		RcUiFont( RCF_LABEL )->getTextSize( "ACHIEVEMENT UNLOCKED", lw, lt );
		Text( RCF_LABEL, RCC_DIM, bar + pad, pad, "ACHIEVEMENT UNLOCKED" );
		Text( RCF_BODY, RCC_HI, bar + pad, pad + lt + RcUiS( 4 ), m_szName );
	}

private:
	int Alpha( const RcUiColor &c ) { return 255 - (int)( c.a * m_flAlpha ); }

	void Fill( const RcUiColor &c, int x0, int y0, int x1, int y1 )
	{
		drawSetColor( c.r, c.g, c.b, Alpha( c ) );
		drawFilledRect( x0, y0, x1, y1 );
	}

	void Text( int font, const RcUiColor &c, int x, int y, const char *text )
	{
		drawSetTextFont( RcUiFont( font ) );
		drawSetTextColor( c.r, c.g, c.b, Alpha( c ) );
		drawSetTextPos( x, y );
		drawPrintText( text, strlen( text ) );
	}

	char m_szName[64];
	float m_flAlpha;
};

static CRcAchToast *s_pRcToast;
static vgui::Panel *s_pRcToastParent;
static cvar_t *rc_achievement_popup;

static void RcAchQueue( const char *name )
{
	if ( s_nRcQueue >= RC_ACH_QUEUE )
		return;
	char *dst = s_szRcQueue[( s_iRcQueueHead + s_nRcQueue ) % RC_ACH_QUEUE];
	strncpy( dst, name, sizeof( s_szRcQueue[0] ) - 1 );
	dst[sizeof( s_szRcQueue[0] ) - 1] = 0;
	s_nRcQueue++;
}

static void RcAchMenu_Frame( void );

void RcAchieve_Frame( void )
{
	if ( !gViewPort )
		return;
	RcAchMenu_Frame();	// B564
	if ( s_pRcToast && s_pRcToastParent != gViewPort )
	{
		// a new viewport (a video mode change): the old one took the popup with it
		s_pRcToast = NULL;
	}
	if ( !s_nRcQueue || !rc_achievement_popup || !rc_achievement_popup->value )
	{
		s_nRcQueue = 0;
		s_dwRcShown = 0;
		if ( s_pRcToast && s_pRcToast->isVisible() )
			s_pRcToast->setVisible( false );
		return;
	}
	DWORD now = GetTickCount();
	if ( !s_dwRcShown )
	{
		s_dwRcShown = now ? now : 1;
		gEngfuncs.pfnPlaySoundByName( "inventory/inventory_toggle.wav", 0.6f );
	}
	DWORD t = now - s_dwRcShown;
	if ( t >= RC_ACH_SHOW_MS )
	{
		s_iRcQueueHead = ( s_iRcQueueHead + 1 ) % RC_ACH_QUEUE;
		s_nRcQueue--;
		s_dwRcShown = 0;
		if ( s_pRcToast )
			s_pRcToast->setVisible( false );
		return;
	}
	float alpha = 1.0f;
	if ( t < RC_ACH_FADE_MS )
		alpha = t / (float)RC_ACH_FADE_MS;
	else if ( t > RC_ACH_SHOW_MS - RC_ACH_FADE_MS )
		alpha = ( RC_ACH_SHOW_MS - t ) / (float)RC_ACH_FADE_MS;

	if ( !s_pRcToast )
	{
		s_pRcToast = new CRcAchToast();
		s_pRcToast->setParent( gViewPort );
		s_pRcToastParent = gViewPort;
	}
	if ( !s_pRcToast->isVisible() )
	{
		// in front of whatever came after it (the menu's panels, an in-game screen)
		gViewPort->removeChild( s_pRcToast );
		gViewPort->addChild( s_pRcToast );
		s_pRcToast->setVisible( true );
	}
	s_pRcToast->SetRc( s_szRcQueue[s_iRcQueueHead], alpha );
}

//-----------------------------------------------------------------------------
// unlocking
//-----------------------------------------------------------------------------
static void RcAchAdd( const RcAchDef_t *def, int difficulty, bool coop )
{
	if ( s_nRcGot >= RC_ACH_MAX_GOT )
		return;
	RcAchGot_t &g = s_RcGot[s_nRcGot++];
	RcAchClean( g.id, sizeof( g.id ), def->id );
	g.time = (long long)time( NULL );
	RcAchClean( g.build, sizeof( g.build ), RECOF_VERSION );
	g.difficulty = difficulty >= 0 && difficulty <= 4 ? difficulty : 0;
	g.coop = coop;
	gEngfuncs.Con_Printf( "Achievement unlocked: %s\n", def->name );
	RcAchQueue( def->name );
}

static void RcAchUnlock( const char *id, int difficulty, bool coop )
{
	const RcAchDef_t *def = RcAchFindDef( id );
	if ( !def )
	{
		gEngfuncs.Con_DPrintf( "ReCoF achievements: %s is not in recof-achievements.json\n", id );
		return;
	}
	if ( !RcAchLoad() )
	{
		gEngfuncs.Con_DPrintf( "ReCoF achievements: no Steam account, %s not kept\n", id );
		return;
	}
	if ( RcAchHas( def->id ) )
		return;
	RcAchAdd( def, difficulty, coop );

	// The Whole Story: the five endings
	if ( !strncmp( def->id, "ending", 6 ) && !RcAchHas( "all_endings" ) )
	{
		const RcAchDef_t *all = RcAchFindDef( "all_endings" );
		bool bAll = all != NULL;
		for ( int i = 1; i <= 5 && bAll; i++ )
		{
			char sz[16];
			_snprintf( sz, sizeof( sz ), "ending%d", i );
			bAll = RcAchHas( sz );
		}
		if ( bAll )
			RcAchAdd( all, difficulty, coop );
	}
	RcAchSave();
}

// RcAchieve: the id, the difficulty (1 Easy to 4 Nightmare, 0 none), flags (1 co-op); hl.dll's RcAchieve
static int __MsgFunc_RcAchieve( const char *pszName, int iSize, void *pbuf )
{
	BEGIN_READ( pbuf, iSize );
	char id[48];
	strncpy( id, READ_STRING(), sizeof( id ) - 1 );
	id[sizeof( id ) - 1] = 0;
	int difficulty = READ_BYTE();
	int flags = READ_BYTE();
	if ( gEngfuncs.pDemoAPI->IsPlayingback() )
		return 1;	// a demo's achievements are not this player's
	RcAchUnlock( id, difficulty, ( flags & 1 ) != 0 );
	return 1;
}

// rc_achieve_status: the account, the file and the count, for a player's report
static void RcAchStatus_f( void )
{
	if ( !RcAchLoad() )
	{
		gEngfuncs.Con_Printf( "ReCoF achievements: no Steam account\n" );
		return;
	}
	static const char *s_pszState[] = { "no file yet", "signed", "changed by hand, set aside at the next unlock" };
	int known = 0;
	for ( int i = 0; i < s_nRcGot; i++ )
	{
		if ( RcAchFindDef( s_RcGot[i].id ) )
			known++;
	}
#if RC_ACHIEVE_OFFICIAL
	const char *pszBuild = "official";
#else
	const char *pszBuild = s_szRcAchUnofficial;
#endif
	gEngfuncs.Con_Printf( "ReCoF achievements: %d of %d, %s.dat (%s), %s build\n", known, s_nRcDef, s_szRcBase,
		s_pszState[s_iRcFile], pszBuild );
	for ( int i = 0; i < s_nRcGot; i++ )
	{
		const RcAchDef_t *def = RcAchFindDef( s_RcGot[i].id );
		gEngfuncs.Con_Printf( "  %s (%s)\n", def ? def->name : s_RcGot[i].id, s_RcGot[i].build );
	}
}

#if !RC_ACHIEVE_OFFICIAL
// rc_achieve_test <id> unlocks it here, or "rc_achieve_test reset" empties the test file: only unofficial builds,
// whose own .dev.dat is never the real one
static void RcAchTest_f( void )
{
	if ( gEngfuncs.Cmd_Argc() < 2 )
	{
		gEngfuncs.Con_Printf( "rc_achieve_test <id> | reset (%s)\n", s_szRcAchUnofficial );
		return;
	}
	const char *arg = gEngfuncs.Cmd_Argv( 1 );
	if ( !strcmp( arg, "reset" ) )
	{
		if ( RcAchLoad() )
		{
			s_nRcGot = 0;
			RcAchSave();
		}
		return;
	}
	RcAchUnlock( arg, (int)gEngfuncs.pfnGetCvarFloat( "difficulty" ), false );
}
#endif

//-----------------------------------------------------------------------------
// B564: the Achievements screen, from the main menu's entry or rc_achievements: the count and a bar, the categories
// on the left, the chosen category's achievements on the right. A hidden one shows as "Hidden achievement" until it
// is unlocked; a description of ??? stays unknown after it
//-----------------------------------------------------------------------------
static const char *s_pszRcAchSkill[5] = { "", "Easy", "Normal", "Hard", "Nightmare" };

enum { RC_ACH_CLOSE = 1, RC_ACH_OPEN = 2, RC_ACH_CAT = 100 };

static const RcAchGot_t *RcAchGot( const char *id )
{
	for ( int i = 0; i < s_nRcGot; i++ )
	{
		if ( !strcmp( s_RcGot[i].id, id ) )
			return &s_RcGot[i];
	}
	return NULL;
}

// the unlocked ones of the list, of a category (-1 all) and how many it has
static int RcAchCount( int cat, int *pAll )
{
	int got = 0, all = 0;
	for ( int i = 0; i < s_nRcDef; i++ )
	{
		if ( cat >= 0 && s_RcDef[i].cat != cat )
			continue;
		all++;
		if ( RcAchGot( s_RcDef[i].id ) )
			got++;
	}
	if ( pAll )
		*pAll = all;
	return got;
}

// the screen's painted parts: text in the rc_ui fonts, filled boxes
class CRcAchPaint : public vgui::Panel
{
public:
	CRcAchPaint() : vgui::Panel( 0, 0, 10, 10 ) { setBgColor( 0, 0, 0, 255 ); }
	virtual void paintBackground() {}

protected:
	// align 0 left, 1 centred in wide, 2 right in wide
	void Text( int font, const RcUiColor &c, int x, int y, const char *text, int align, int wide )
	{
		vgui::Font *pFont = RcUiFont( font );
		int tw = 0, tt = 0;
		if ( align )
			pFont->getTextSize( text, tw, tt );
		if ( align == 1 )
			x += ( wide - tw ) / 2;
		else if ( align == 2 )
			x += wide - tw;
		drawSetTextFont( pFont );
		drawSetTextColor( c.r, c.g, c.b, 255 - c.a );
		drawSetTextPos( x, y );
		drawPrintText( text, strlen( text ) );
	}

	void Fill( const RcUiColor &c, int x0, int y0, int x1, int y1 )
	{
		drawSetColor( c.r, c.g, c.b, 255 - c.a );
		drawFilledRect( x0, y0, x1, y1 );
	}
};

// the count, the bar and what is wrong with the file, if anything
class CRcAchHead : public CRcAchPaint
{
public:
	virtual void paint()
	{
		int wide, tall, all = 0;
		getSize( wide, tall );
		int got = RcAchCount( -1, &all );
		char sz[96];
		_snprintf( sz, sizeof( sz ), "%d of %d unlocked", got, all );
		sz[sizeof( sz ) - 1] = 0;
		Text( RCF_BODY, RCC_HI, 0, 0, sz, 0, wide );

		const char *pszNote = NULL;
		if ( !s_ulRcSid )
			pszNote = "No Steam account: achievements are not kept";
		else if ( s_iRcFile == RCACH_BAD )
			pszNote = "The file was changed by hand and does not count";
		else if ( !RC_ACHIEVE_OFFICIAL )
			pszNote = "Unofficial build: kept apart from the real ones";
		if ( pszNote )
			Text( RCF_LABEL, RCC_ACCENT, 0, RcUiS( 2 ), pszNote, 2, wide );

		int y = RcUiS( 30 ), h = RcUiS( 6 ) > 3 ? RcUiS( 6 ) : 3;
		Fill( RCC_INPUT, 0, y, wide, y + h );
		if ( all && got )
		{
			Fill( RCC_FILL, 0, y, wide * got / all, y + h );
		}
	}
};

// the rows of one category
class CRcAchList : public CRcAchPaint
{
public:
	CRcAchList() { m_iCat = 0; }

	virtual void paint()
	{
		int wide, tall;
		getSize( wide, tall );
		if ( !s_nRcDef )
		{
			Text( RCF_BODY, RCC_DIM, 0, 0, "The list of achievements (recof-achievements.json) is missing.", 0, wide );
			return;
		}
		int row = RcUiS( 54 ), y = 0, pad = RcUiS( 14 ), bar = RcUiS( 3 ) > 2 ? RcUiS( 3 ) : 2;
		for ( int i = 0; i < s_nRcDef && y + row <= tall + 1; i++ )
		{
			const RcAchDef_t &d = s_RcDef[i];
			if ( d.cat != m_iCat )
				continue;
			const RcAchGot_t *g = RcAchGot( d.id );
			bool bShow = g || !d.hidden;
			if ( y )
			{
				Fill( RCC_SEPARATOR, 0, y, wide, y + 1 );
			}
			if ( g )
			{
				Fill( RCC_ACCENT, 0, y + RcUiS( 10 ), bar, y + row - RcUiS( 10 ) );
			}
			Text( RCF_BODY, g ? RCC_HI : RCC_DIM, pad, y + RcUiS( 8 ), bShow ? d.name : "Hidden achievement", 0, wide );
			Text( RCF_LABEL, g ? RCC_TEXT : RCC_DISABLED, pad, y + RcUiS( 31 ), bShow ? d.desc : "???", 0, wide );
			if ( g )
			{
				char date[32] = "", sz[64];
				time_t t = (time_t)g->time;
				struct tm *tm = t > 0 ? localtime( &t ) : NULL;
				if ( tm )
					strftime( date, sizeof( date ), "%d %b %Y", tm );
				Text( RCF_LABEL, RCC_DIM, 0, y + RcUiS( 10 ), date[0] == '0' ? date + 1 : date, 2, wide - pad );
				_snprintf( sz, sizeof( sz ), "%s%s%s", g->difficulty > 0 && g->difficulty <= 4 ? s_pszRcAchSkill[g->difficulty] : "",
					g->coop && g->difficulty > 0 ? ", " : "", g->coop ? "co-op" : "" );
				sz[sizeof( sz ) - 1] = 0;
				Text( RCF_LABEL, RCC_DIM, 0, y + RcUiS( 31 ), sz, 2, wide - pad );
			}
			y += row;
		}
	}

	int m_iCat;
};

class CRcAchHandler : public ActionSignal
{
public:
	CRcAchHandler( int cmd ) { m_cmd = cmd; }
	virtual void actionPerformed( Panel *panel );
private:
	int m_cmd;
};

static CGameMenu *s_pRcAchMenu;

class CRcAchPanel : public vgui::Panel
{
public:
	CRcAchPanel() : vgui::Panel( 0, 0, ScreenWidth, ScreenHeight )
	{
		setBgColor( 0, 0, 0, 255 );
		m_flScale = 0;
		m_pFrame = new CRcUiFrame( "Achievements", 0, 0, 10, 10 );
		m_pFrame->setParent( this );
		m_pClose = AddButton( "X", CRcUiButton::STYLE_ROW, RCF_TITLE, RC_ACH_CLOSE );
		m_pClose->setRcCentred( true );
		for ( int i = 0; i < s_nRcCat; i++ )
			m_pCat[i] = AddButton( s_RcCat[i].name, CRcUiButton::STYLE_ROW, RCF_BUTTON, RC_ACH_CAT + i );
		m_pHead = new CRcAchHead();
		m_pHead->setParent( m_pFrame );
		m_pList = new CRcAchList();
		m_pList->setParent( m_pFrame );
		setVisible( false );
	}

	void Layout( void )
	{
		m_flScale = RcUiScale();
		setBounds( 0, 0, ScreenWidth, ScreenHeight );
		int W = RcUiS( 780 ), H = RcUiS( 560 );
		if ( W > ScreenWidth - 32 )
			W = ScreenWidth - 32;
		if ( H > ScreenHeight - 16 )
			H = ScreenHeight - 16;
		int x0 = ( ScreenWidth - W ) / 2, y0 = ( ScreenHeight - H ) / 2;
		m_pFrame->setBounds( x0, y0, W, H );
		int band = m_pFrame->bandTall(), pad = RcUiS( 24 );
		m_pClose->setBounds( W - band, 0, band, band );
		m_pHead->setBounds( pad, band + RcUiS( 16 ), W - 2 * pad, RcUiS( 40 ) );
		int top = band + RcUiS( 72 ), left = RcUiS( 200 );
		for ( int i = 0; i < s_nRcCat; i++ )
			m_pCat[i]->setBounds( pad, top + i * RcUiS( 36 ), left, RcUiS( 32 ) );
		int lx = pad + left + RcUiS( 16 );
		m_pList->setBounds( lx, top, W - lx - pad, H - top - RcUiS( 16 ) );
	}

	void Refresh( void )
	{
		for ( int i = 0; i < s_nRcCat; i++ )
		{
			int all = 0, got = RcAchCount( i, &all );
			char sz[96];
			_snprintf( sz, sizeof( sz ), "%s   %d/%d", s_RcCat[i].name, got, all );
			sz[sizeof( sz ) - 1] = 0;
			m_pCat[i]->setRcText( sz );
			m_pCat[i]->setRcSelected( i == m_pList->m_iCat );
		}
		m_pHead->repaint();
		m_pList->repaint();
	}

	void Open( void )
	{
		RcAchLoad();
		Layout();
		Refresh();
		setVisible( true );
		if ( s_pRcAchMenu )
			s_pRcAchMenu->Panel::setVisible( false );	// Panel's: CGameMenu's own would start its music again
		gViewPort->UpdateCursorState();
	}

	void Close( void )
	{
		setVisible( false );
		if ( s_pRcAchMenu && strstr( gEngfuncs.pfnGetLevelName(), "game_menu" ) )
			s_pRcAchMenu->Panel::setVisible( true );
		gViewPort->UpdateCursorState();
	}

	void Command( int cmd )
	{
		gEngfuncs.pfnPlaySoundByName( "ui/3d_click.wav", 0.5 );
		if ( cmd == RC_ACH_CLOSE )
			Close();
		else if ( cmd >= RC_ACH_CAT && cmd < RC_ACH_CAT + s_nRcCat )
		{
			m_pList->m_iCat = cmd - RC_ACH_CAT;
			Refresh();
		}
	}

	// each frame while it shows: a new scale, or a popup's unlock behind it
	void Frame( void )
	{
		if ( RcUiScale() != m_flScale || getWide() != ScreenWidth )
			Layout();
		Refresh();
	}

	virtual void paintBackground()
	{
		int wide, tall;
		getPaintSize( wide, tall );
		drawSetColor( RCC_SCRIM.r, RCC_SCRIM.g, RCC_SCRIM.b, 255 - RCC_SCRIM.a );
		drawFilledRect( 0, 0, wide, tall );
	}

private:
	CRcUiButton *AddButton( const char *text, int style, int font, int cmd )
	{
		CRcUiButton *p = new CRcUiButton( text, 0, 0, 10, 10, style, font );
		p->setParent( m_pFrame );
		p->addActionSignal( new CRcAchHandler( cmd ) );
		return p;
	}

	CRcUiFrame *m_pFrame;
	CRcUiButton *m_pClose;
	CRcUiButton *m_pCat[RC_ACH_MAX_CAT];
	CRcAchHead *m_pHead;
	CRcAchList *m_pList;
	float m_flScale;
};

static CRcAchPanel *s_pRcAchPanel;
static vgui::Panel *s_pRcAchPanelParent;

void CRcAchHandler::actionPerformed( Panel *panel )
{
	if ( !gViewPort )
		return;
	if ( s_pRcAchPanel && s_pRcAchPanelParent != gViewPort )
		s_pRcAchPanel = NULL;	// a new viewport took the old one with it
	if ( !s_pRcAchPanel )
	{
		s_pRcAchPanel = new CRcAchPanel();
		s_pRcAchPanel->setParent( gViewPort );
		s_pRcAchPanelParent = gViewPort;
	}
	if ( m_cmd == RC_ACH_OPEN )
	{
		gEngfuncs.pfnPlaySoundByName( "ui/3d_click.wav", 0.5 );
		s_pRcAchPanel->Open();
		return;
	}
	s_pRcAchPanel->Command( m_cmd );
}

static void RcAchMenu_Frame( void )
{
	if ( RcAchMenu_Visible() )
		s_pRcAchPanel->Frame();
}

// rc_achievements, the modern menu's Extras, Achievements
void RcAchMenu_Open( void )
{
	CRcAchHandler open( RC_ACH_OPEN );
	open.actionPerformed( NULL );
}

// TeamFortressViewport::UpdateCursorState: the screen needs the mouse cursor
bool RcAchMenu_Visible( void )
{
	return s_pRcAchPanel && s_pRcAchPanelParent == gViewPort && s_pRcAchPanel->isVisible();
}

//-----------------------------------------------------------------------------
// B564: the picture menu's "Achievements" entry, under Unlockables: a picture in the look of the menu's other labels,
// made as the co-op entry's (rc_coopmenu.cpp): 280 x 38 alpha values, top row first, run-length coded as (count,
// value) byte pairs; the streak is the co-op label's with its text taken out, the text Arial at 25.4 px
//-----------------------------------------------------------------------------
static const unsigned char s_ucRcAchLabel[] =
{
	255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 221, 0, 1, 1, 1, 2, 10, 3, 1, 4,
	1, 5, 13, 6, 1, 89, 2, 255, 1, 151, 21, 6, 1, 92, 1, 255, 1, 216, 4, 6, 1, 5, 2, 3,
	1, 4, 1, 6, 1, 7, 1, 9, 1, 88, 1, 255, 1, 220, 2, 11, 5, 10, 24, 9, 21, 8, 1, 7,
	1, 6, 1, 4, 1, 3, 1, 1, 37, 0, 1, 6, 1, 131, 1, 55, 114, 0, 1, 2, 1, 5, 10, 6,
	1, 8, 14, 11, 1, 187, 1, 255, 1, 254, 1, 243, 1, 13, 8, 11, 4, 12, 8, 13, 1, 92, 1, 255,
	1, 216, 4, 13, 1, 11, 1, 10, 1, 11, 1, 13, 1, 16, 1, 18, 1, 20, 1, 88, 1, 255, 1, 220,
	2, 27, 2, 25, 3, 24, 2, 23, 22, 22, 21, 18, 1, 14, 1, 12, 1, 10, 1, 8, 1, 6, 1, 3,
	1, 1, 35, 0, 1, 204, 1, 255, 1, 60, 114, 0, 1, 2, 1, 5, 10, 6, 1, 8, 13, 11, 1, 30,
	1, 253, 1, 234, 1, 193, 1, 255, 1, 104, 6, 11, 2, 12, 2, 13, 2, 14, 2, 15, 6, 16, 1, 92,
	1, 255, 1, 216, 4, 16, 2, 15, 1, 16, 1, 18, 2, 19, 1, 20, 1, 88, 1, 255, 1, 220, 1, 26,
	1, 27, 2, 25, 3, 24, 2, 23, 16, 22, 5, 21, 6, 19, 1, 18, 16, 13, 2, 9, 1, 8, 1, 7,
	1, 6, 1, 4, 1, 1, 34, 0, 1, 244, 1, 255, 1, 60, 114, 0, 1, 2, 1, 5, 10, 6, 1, 8,
	13, 11, 1, 127, 1, 255, 1, 175, 1, 115, 1, 255, 1, 208, 7, 11, 1, 12, 2, 13, 2, 14, 2, 15,
	6, 16, 1, 92, 1, 255, 1, 216, 13, 16, 1, 18, 1, 20, 1, 21, 2, 19, 5, 18, 16, 17, 5, 16,
	5, 14, 1, 13, 9, 12, 8, 9, 5, 6, 1, 5, 1, 3, 1, 1, 33, 0, 1, 244, 1, 255, 1, 60,
	114, 0, 1, 2, 1, 5, 10, 6, 1, 8, 13, 11, 1, 222, 1, 255, 1, 100, 1, 30, 1, 254, 1, 255,
	1, 56, 6, 11, 2, 12, 9, 13, 2, 15, 1, 92, 1, 255, 1, 216, 2, 16, 7, 17, 34, 16, 6, 15,
	2, 14, 6, 12, 2, 10, 2, 9, 6, 7, 1, 5, 2, 4, 1, 3, 8, 1, 29, 0, 1, 244, 1, 255,
	1, 60, 114, 0, 1, 2, 1, 5, 10, 6, 1, 8, 7, 11, 1, 12, 4, 17, 1, 66, 1, 255, 1, 252,
	2, 23, 1, 196, 1, 255, 1, 161, 6, 28, 1, 33, 2, 34, 1, 129, 1, 210, 1, 243, 1, 236, 1, 202,
	1, 112, 4, 34, 1, 92, 1, 255, 1, 216, 1, 37, 1, 132, 1, 216, 1, 248, 1, 235, 1, 179, 1, 62,
	1, 39, 3, 41, 1, 88, 1, 255, 1, 220, 5, 41, 1, 133, 1, 211, 1, 245, 1, 244, 1, 206, 1, 122,
	5, 42, 1, 128, 1, 255, 1, 209, 5, 42, 1, 43, 1, 59, 1, 255, 1, 245, 4, 43, 1, 133, 1, 211,
	1, 245, 1, 244, 1, 206, 1, 122, 5, 45, 1, 92, 1, 255, 1, 156, 1, 46, 1, 139, 1, 222, 1, 248,
	1, 228, 1, 153, 1, 46, 1, 47, 1, 48, 1, 170, 1, 235, 1, 249, 1, 214, 1, 110, 8, 38, 1, 133,
	1, 211, 1, 245, 1, 244, 1, 206, 1, 122, 5, 38, 1, 92, 1, 255, 1, 160, 1, 38, 1, 134, 1, 217,
	1, 248, 1, 237, 1, 179, 1, 63, 1, 28, 1, 27, 1, 24, 1, 144, 5, 255, 1, 116, 2, 21, 1, 25,
	1, 141, 1, 215, 1, 248, 1, 243, 1, 212, 1, 139, 1, 26, 5, 10, 1, 8, 1, 7, 1, 6, 1, 4,
	1, 2, 1, 1, 91, 0, 1, 2, 1, 5, 10, 6, 1, 8, 6, 11, 1, 13, 1, 16, 4, 22, 1, 164,
	1, 255, 1, 185, 1, 28, 1, 29, 1, 107, 1, 255, 1, 247, 1, 31, 6, 36, 1, 60, 1, 232, 1, 255,
	1, 249, 1, 204, 1, 211, 1, 253, 1, 255, 1, 205, 3, 36, 1, 92, 1, 255, 1, 233, 1, 218, 1, 255,
	1, 222, 1, 204, 1, 244, 1, 255, 1, 253, 1, 84, 3, 51, 1, 88, 1, 255, 1, 220, 3, 51, 1, 52,
	1, 232, 1, 255, 1, 251, 1, 214, 1, 205, 1, 250, 1, 255, 1, 216, 5, 55, 1, 254, 1, 255, 1, 55,
	3, 56, 2, 55, 1, 152, 1, 255, 1, 162, 1, 55, 2, 54, 1, 232, 1, 255, 1, 251, 1, 214, 1, 205,
	1, 250, 1, 255, 1, 216, 4, 52, 1, 92, 1, 255, 1, 181, 1, 222, 1, 254, 2, 212, 1, 253, 1, 255,
	1, 207, 1, 71, 1, 247, 1, 246, 1, 205, 1, 227, 2, 255, 1, 127, 5, 41, 1, 52, 1, 232, 1, 255,
	1, 251, 1, 214, 1, 205, 1, 250, 1, 255, 1, 216, 4, 41, 1, 92, 1, 255, 1, 181, 1, 216, 1, 255,
	1, 227, 1, 201, 1, 244, 1, 255, 1, 253, 1, 83, 1, 35, 1, 34, 1, 108, 1, 192, 1, 253, 1, 255,
	1, 207, 1, 192, 1, 87, 2, 31, 1, 231, 1, 255, 1, 242, 1, 206, 1, 207, 1, 247, 1, 255, 1, 236,
	1, 42, 3, 14, 1, 13, 1, 11, 1, 9, 1, 7, 1, 5, 1, 3, 1, 1, 91, 0, 1, 2, 1, 5,
	1, 6, 1, 7, 1, 8, 1, 9, 1, 10, 1, 12, 1, 13, 1, 14, 1, 15, 1, 16, 1, 18, 1, 20,
	4, 21, 1, 23, 1, 25, 1, 27, 4, 29, 1, 246, 1, 255, 1, 94, 2, 31, 1, 32, 1, 251, 1, 255,
	1, 113, 4, 32, 2, 33, 1, 231, 1, 255, 1, 174, 3, 33, 1, 41, 1, 223, 1, 255, 1, 152, 2, 33,
	1, 92, 2, 255, 1, 232, 1, 66, 3, 35, 1, 192, 1, 255, 1, 220, 3, 37, 1, 88, 1, 255, 1, 220,
	3, 37, 1, 230, 1, 255, 1, 182, 4, 37, 1, 184, 1, 255, 1, 206, 4, 37, 1, 189, 1, 255, 1, 136,
	1, 37, 2, 39, 2, 38, 1, 238, 1, 255, 1, 66, 2, 36, 1, 230, 1, 255, 1, 182, 3, 36, 1, 35,
	1, 184, 1, 255, 1, 206, 3, 33, 1, 92, 2, 255, 1, 225, 1, 48, 2, 33, 1, 71, 2, 255, 1, 253,
	1, 170, 3, 27, 1, 144, 1, 255, 1, 242, 5, 27, 1, 230, 1, 255, 1, 182, 4, 27, 1, 184, 1, 255,
	1, 206, 3, 27, 1, 92, 2, 255, 1, 227, 1, 66, 3, 27, 1, 192, 1, 255, 1, 221, 2, 23, 2, 21,
	1, 244, 1, 255, 1, 60, 1, 21, 1, 20, 1, 19, 1, 161, 1, 255, 1, 172, 3, 14, 1, 24, 1, 204,
	1, 255, 1, 178, 3, 8, 1, 7, 1, 5, 1, 3, 3, 1, 92, 0, 1, 2, 1, 5, 1, 7, 1, 9,
	1, 11, 1, 13, 1, 15, 1, 18, 1, 20, 1, 22, 1, 24, 1, 26, 1, 28, 1, 30, 3, 31, 1, 32,
	1, 34, 2, 36, 3, 37, 1, 104, 1, 255, 1, 246, 4, 38, 1, 180, 1, 255, 1, 216, 5, 38, 1, 122,
	1, 255, 1, 217, 5, 38, 1, 74, 1, 233, 1, 181, 2, 38, 1, 92, 2, 255, 1, 77, 4, 39, 1, 52,
	2, 255, 3, 39, 1, 88, 1, 255, 1, 220, 2, 40, 1, 130, 1, 255, 1, 217, 6, 40, 1, 233, 1, 255,
	1, 86, 3, 40, 1, 92, 1, 255, 1, 226, 1, 40, 1, 41, 2, 40, 1, 82, 1, 255, 1, 224, 1, 39,
	1, 38, 1, 130, 1, 255, 1, 217, 2, 38, 1, 37, 2, 36, 1, 33, 1, 233, 1, 255, 1, 86, 2, 33,
	1, 92, 2, 255, 1, 75, 4, 33, 1, 205, 1, 255, 1, 229, 5, 29, 2, 255, 1, 41, 3, 29, 1, 130,
	1, 255, 1, 217, 1, 27, 5, 26, 1, 233, 1, 255, 1, 86, 2, 24, 1, 92, 2, 255, 1, 72, 4, 21,
	1, 55, 2, 255, 1, 27, 1, 20, 2, 18, 1, 244, 1, 255, 1, 60, 1, 18, 1, 16, 1, 14, 1, 211,
	1, 255, 1, 84, 4, 11, 1, 63, 1, 235, 1, 191, 3, 6, 1, 5, 1, 3, 1, 1, 95, 0, 1, 2,
	1, 5, 1, 6, 1, 7, 1, 8, 1, 9, 1, 10, 1, 12, 1, 13, 1, 14, 1, 15, 1, 16, 1, 18,
	1, 20, 3, 21, 1, 23, 1, 25, 5, 26, 1, 201, 1, 255, 1, 168, 2, 27, 2, 28, 1, 89, 2, 255,
	1, 65, 4, 29, 1, 199, 1, 255, 1, 121, 2, 29, 1, 30, 3, 31, 4, 33, 1, 92, 1, 255, 1, 246,
	6, 33, 2, 255, 1, 44, 2, 33, 1, 88, 1, 255, 1, 220, 2, 35, 1, 212, 1, 255, 1, 125, 6, 36,
	1, 156, 1, 255, 1, 162, 1, 37, 1, 40, 2, 39, 1, 241, 1, 255, 1, 63, 3, 39, 1, 176, 1, 255,
	1, 128, 1, 40, 1, 41, 1, 212, 1, 255, 1, 125, 1, 41, 4, 42, 1, 44, 1, 156, 1, 255, 1, 162,
	2, 44, 1, 92, 1, 255, 1, 248, 5, 44, 1, 173, 1, 255, 1, 162, 5, 42, 1, 252, 1, 255, 1, 55,
	3, 42, 1, 212, 1, 255, 1, 125, 1, 37, 5, 35, 1, 156, 1, 255, 1, 162, 2, 27, 1, 92, 1, 255,
	1, 246, 6, 27, 2, 255, 1, 43, 1, 20, 2, 17, 1, 244, 1, 255, 1, 60, 1, 17, 1, 14, 1, 12,
	1, 181, 1, 255, 1, 219, 1, 82, 1, 12, 3, 10, 1, 9, 1, 7, 3, 5, 1, 4, 1, 2, 96, 0,
	1, 2, 1, 5, 10, 6, 1, 8, 4, 11, 1, 13, 1, 15, 4, 16, 1, 42, 2, 255, 1, 77, 1, 18,
	1, 19, 1, 20, 1, 22, 1, 24, 1, 243, 1, 255, 1, 170, 1, 30, 1, 32, 1, 33, 1, 34, 1, 236,
	1, 255, 1, 75, 2, 34, 2, 36, 2, 37, 4, 39, 1, 92, 1, 255, 1, 223, 6, 39, 1, 252, 1, 255,
	1, 52, 2, 39, 1, 88, 1, 255, 1, 220, 2, 42, 1, 253, 1, 255, 1, 213, 6, 192, 1, 222, 1, 255,
	1, 202, 1, 50, 1, 52, 2, 51, 1, 153, 1, 255, 1, 155, 1, 51, 2, 52, 1, 250, 1, 254, 1, 54,
	1, 55, 1, 57, 1, 253, 1, 255, 1, 213, 6, 192, 1, 222, 1, 255, 1, 202, 2, 59, 1, 92, 1, 255,
	1, 227, 5, 59, 1, 168, 1, 255, 1, 142, 5, 59, 1, 248, 1, 255, 4, 59, 1, 253, 1, 255, 1, 213,
	6, 192, 1, 222, 1, 255, 1, 202, 2, 42, 1, 92, 1, 255, 1, 222, 6, 42, 2, 255, 1, 47, 2, 32,
	1, 29, 1, 244, 1, 255, 1, 60, 1, 29, 1, 26, 1, 24, 1, 61, 1, 250, 2, 255, 1, 250, 1, 195,
	1, 126, 1, 50, 1, 9, 1, 7, 3, 5, 1, 4, 1, 2, 96, 0, 1, 2, 1, 5, 10, 6, 1, 8,
	4, 11, 1, 13, 1, 15, 4, 16, 1, 141, 10, 255, 1, 250, 4, 29, 1, 254, 1, 255, 1, 63, 2, 29,
	2, 36, 2, 37, 4, 40, 1, 92, 1, 255, 1, 216, 6, 40, 1, 252, 1, 255, 1, 52, 2, 40, 1, 88,
	1, 255, 1, 220, 2, 43, 11, 255, 1, 218, 1, 53, 3, 55, 1, 56, 1, 255, 1, 239, 2, 56, 1, 106,
	1, 255, 1, 191, 2, 58, 1, 60, 11, 255, 1, 218, 2, 60, 1, 92, 1, 255, 1, 216, 5, 60, 1, 168,
	1, 255, 1, 140, 5, 60, 1, 248, 1, 255, 4, 60, 11, 255, 1, 218, 2, 46, 1, 92, 1, 255, 1, 216,
	6, 46, 2, 255, 1, 48, 2, 36, 1, 33, 1, 244, 1, 255, 1, 60, 1, 33, 1, 30, 1, 28, 1, 26,
	1, 53, 1, 182, 1, 250, 4, 255, 1, 212, 1, 62, 3, 5, 1, 4, 1, 2, 96, 0, 1, 2, 1, 5,
	10, 6, 1, 8, 4, 11, 1, 13, 1, 15, 4, 16, 1, 233, 11, 255, 1, 122, 3, 24, 1, 244, 1, 255,
	1, 75, 2, 24, 1, 29, 1, 30, 1, 31, 1, 32, 4, 33, 1, 92, 1, 255, 1, 216, 6, 33, 1, 252,
	1, 255, 1, 52, 2, 33, 1, 88, 1, 255, 1, 220, 2, 34, 2, 255, 1, 73, 14, 34, 1, 214, 1, 255,
	1, 81, 1, 34, 1, 199, 1, 255, 1, 95, 2, 33, 1, 32, 2, 255, 1, 73, 11, 32, 1, 92, 1, 255,
	1, 216, 2, 32, 3, 30, 1, 168, 1, 255, 1, 140, 5, 30, 1, 248, 1, 255, 1, 56, 3, 30, 2, 255,
	1, 73, 1, 28, 5, 26, 1, 24, 4, 20, 1, 92, 1, 255, 1, 216, 6, 20, 2, 255, 1, 48, 1, 15,
	1, 14, 1, 11, 1, 244, 1, 255, 1, 60, 1, 11, 1, 9, 1, 7, 3, 5, 1, 15, 1, 81, 1, 147,
	1, 214, 2, 255, 1, 246, 1, 32, 2, 5, 1, 4, 1, 2, 96, 0, 1, 2, 1, 5, 10, 6, 1, 8,
	4, 11, 1, 13, 1, 15, 2, 16, 1, 17, 1, 80, 2, 255, 1, 61, 2, 17, 1, 18, 1, 19, 2, 20,
	1, 21, 1, 220, 1, 255, 1, 223, 3, 22, 1, 205, 1, 255, 1, 119, 2, 22, 4, 24, 1, 237, 1, 209,
	1, 34, 1, 25, 1, 92, 1, 255, 1, 216, 1, 26, 5, 27, 1, 252, 1, 255, 1, 52, 2, 28, 1, 88,
	1, 255, 1, 220, 2, 30, 1, 221, 1, 255, 1, 126, 8, 31, 6, 32, 1, 118, 1, 255, 1, 165, 1, 34,
	1, 255, 1, 243, 3, 32, 1, 33, 1, 221, 1, 255, 1, 126, 1, 33, 3, 34, 7, 35, 1, 92, 1, 255,
	1, 216, 5, 35, 1, 168, 1, 255, 1, 140, 5, 35, 1, 248, 1, 255, 1, 56, 1, 33, 2, 31, 1, 221,
	1, 255, 1, 126, 1, 30, 5, 28, 1, 26, 4, 21, 1, 92, 1, 255, 1, 216, 6, 21, 2, 255, 1, 48,
	1, 16, 2, 13, 1, 244, 1, 255, 1, 60, 1, 13, 1, 10, 1, 8, 7, 6, 1, 56, 1, 242, 1, 255,
	1, 115, 2, 5, 1, 4, 1, 2, 96, 0, 1, 2, 1, 5, 10, 6, 1, 8, 4, 11, 1, 12, 1, 14,
	3, 16, 1, 178, 1, 255, 1, 216, 5, 19, 1, 22, 2, 25, 1, 115, 2, 255, 1, 75, 2, 25, 1, 131,
	1, 255, 1, 212, 3, 25, 1, 28, 1, 29, 1, 94, 1, 255, 1, 236, 2, 29, 1, 92, 1, 255, 1, 216,
	3, 31, 3, 32, 1, 252, 1, 255, 1, 52, 2, 33, 1, 88, 1, 255, 1, 220, 2, 37, 1, 144, 1, 255,
	1, 232, 6, 37, 1, 194, 1, 228, 1, 126, 6, 37, 1, 251, 1, 240, 1, 125, 1, 255, 1, 157, 4, 42,
	1, 144, 1, 255, 1, 232, 6, 42, 1, 194, 1, 228, 1, 126, 2, 42, 1, 92, 1, 255, 1, 216, 5, 43,
	1, 168, 1, 255, 1, 140, 5, 43, 1, 248, 1, 255, 1, 56, 3, 41, 1, 144, 1, 255, 1, 232, 1, 38,
	5, 36, 1, 194, 1, 228, 1, 126, 2, 31, 1, 92, 1, 255, 1, 216, 6, 25, 2, 255, 1, 48, 1, 20,
	2, 18, 1, 242, 1, 255, 1, 61, 1, 18, 1, 16, 1, 19, 1, 197, 1, 236, 1, 31, 4, 11, 1, 10,
	1, 202, 1, 255, 1, 118, 2, 5, 1, 4, 1, 2, 96, 0, 1, 2, 1, 5, 10, 6, 1, 8, 5, 11,
	1, 13, 1, 15, 1, 17, 1, 24, 1, 251, 1, 255, 1, 117, 9, 26, 1, 246, 1, 255, 1, 179, 3, 26,
	1, 236, 1, 255, 1, 163, 3, 26, 1, 61, 1, 237, 1, 255, 1, 121, 2, 26, 1, 92, 1, 255, 1, 216,
	2, 36, 2, 37, 2, 38, 1, 252, 1, 255, 1, 52, 2, 43, 1, 88, 1, 255, 1, 220, 3, 43, 1, 239,
	1, 255, 1, 190, 4, 43, 1, 153, 1, 255, 1, 253, 1, 48, 6, 43, 1, 179, 1, 255, 1, 242, 1, 255,
	1, 61, 5, 48, 1, 239, 1, 255, 1, 190, 4, 48, 1, 153, 1, 255, 1, 253, 1, 48, 2, 44, 1, 92,
	1, 255, 1, 216, 5, 44, 1, 168, 1, 255, 1, 140, 5, 44, 1, 248, 1, 255, 1, 56, 4, 44, 1, 239,
	1, 255, 1, 190, 4, 32, 1, 153, 1, 255, 1, 253, 1, 48, 2, 32, 1, 92, 1, 255, 1, 216, 6, 32,
	2, 255, 1, 48, 1, 21, 2, 19, 1, 230, 1, 255, 1, 92, 1, 19, 1, 17, 1, 16, 1, 202, 1, 255,
	1, 193, 1, 27, 3, 11, 1, 92, 1, 253, 1, 254, 1, 44, 2, 5, 1, 4, 1, 2, 96, 0, 1, 2,
	1, 5, 10, 6, 1, 8, 6, 11, 1, 13, 1, 16, 1, 118, 1, 255, 1, 250, 10, 30, 1, 157, 1, 255,
	1, 253, 1, 30, 1, 41, 1, 45, 1, 62, 1, 239, 1, 255, 1, 245, 1, 200, 1, 219, 2, 255, 1, 170,
	3, 45, 1, 92, 1, 255, 1, 216, 1, 52, 1, 53, 2, 54, 1, 55, 1, 56, 1, 252, 1, 255, 3, 60,
	1, 88, 1, 255, 1, 220, 3, 60, 1, 64, 1, 238, 1, 255, 1, 252, 1, 207, 1, 204, 1, 244, 1, 255,
	1, 251, 1, 89, 7, 60, 1, 82, 2, 255, 1, 219, 1, 66, 4, 65, 1, 60, 1, 64, 1, 238, 1, 255,
	1, 252, 1, 207, 1, 204, 1, 244, 1, 255, 1, 251, 1, 89, 3, 60, 1, 92, 1, 255, 1, 216, 5, 60,
	1, 168, 1, 255, 1, 140, 5, 53, 1, 248, 1, 255, 1, 56, 4, 53, 1, 64, 1, 238, 1, 255, 1, 252,
	1, 207, 1, 204, 1, 244, 1, 255, 1, 251, 1, 89, 3, 38, 1, 92, 1, 255, 1, 216, 6, 38, 2, 255,
	1, 48, 1, 25, 2, 24, 1, 180, 1, 255, 1, 246, 1, 198, 1, 99, 1, 23, 1, 43, 1, 236, 1, 255,
	1, 251, 1, 213, 1, 199, 1, 230, 2, 255, 1, 120, 3, 5, 1, 4, 1, 2, 96, 0, 1, 2, 1, 3,
	9, 4, 1, 5, 1, 6, 7, 8, 1, 10, 1, 214, 1, 255, 1, 173, 10, 22, 1, 50, 2, 255, 1, 131,
	1, 29, 1, 30, 2, 33, 1, 144, 1, 218, 1, 248, 1, 243, 1, 196, 1, 94, 4, 33, 1, 92, 1, 255,
	1, 216, 1, 37, 2, 38, 3, 39, 1, 252, 1, 255, 1, 52, 2, 43, 1, 88, 1, 255, 1, 220, 5, 43,
	1, 137, 1, 212, 1, 245, 1, 243, 1, 213, 1, 151, 9, 45, 1, 44, 1, 235, 1, 255, 1, 124, 3, 43,
	2, 42, 3, 41, 1, 137, 1, 212, 1, 245, 1, 243, 1, 213, 1, 151, 5, 40, 1, 92, 1, 255, 1, 216,
	5, 40, 1, 168, 1, 255, 1, 140, 1, 39, 4, 36, 1, 248, 1, 255, 1, 56, 5, 36, 1, 33, 1, 137,
	1, 212, 1, 245, 1, 243, 1, 213, 1, 151, 1, 39, 4, 25, 1, 92, 1, 255, 1, 216, 6, 25, 2, 255,
	1, 48, 3, 16, 1, 28, 1, 179, 1, 242, 1, 255, 1, 173, 2, 15, 1, 33, 1, 148, 1, 215, 1, 246,
	1, 250, 1, 228, 1, 169, 1, 61, 4, 4, 1, 3, 1, 1, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0,
	255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 120, 0,
};

#define RC_ACH_LABEL_W	280
#define RC_ACH_LABEL_H	38

// the label as a 32-bit TGA in memory (bottom row first, as the menu's own files), in one colour
static BitmapTGA *RcAchLabel( int r, int g, int b )
{
	const int size = 18 + RC_ACH_LABEL_W * RC_ACH_LABEL_H * 4;
	unsigned char *buf = new unsigned char[size];
	memset( buf, 0, size );
	buf[2] = 2;	// uncompressed true colour
	buf[12] = RC_ACH_LABEL_W & 255;
	buf[13] = RC_ACH_LABEL_W >> 8;
	buf[14] = RC_ACH_LABEL_H & 255;
	buf[15] = RC_ACH_LABEL_H >> 8;
	buf[16] = 32;
	buf[17] = 8;	// 8 alpha bits
	int p = 0;
	for ( int k = 0; k + 1 < (int)sizeof( s_ucRcAchLabel ); k += 2 )
	{
		for ( int n = 0; n < s_ucRcAchLabel[k] && p < RC_ACH_LABEL_W * RC_ACH_LABEL_H; n++, p++ )
		{
			int x = p % RC_ACH_LABEL_W, y = p / RC_ACH_LABEL_W;
			unsigned char *px = buf + 18 + ( ( RC_ACH_LABEL_H - 1 - y ) * RC_ACH_LABEL_W + x ) * 4;
			px[0] = b;
			px[1] = g;
			px[2] = r;
			px[3] = s_ucRcAchLabel[k + 1];
		}
	}
	BitmapTGA *pImage = vgui_LoadTGAFromMemory( buf, size );
	delete [] buf;
	if ( pImage )
		pImage->setColor( Color( 255, 255, 255, 0 ) );
	return pImage;
}

static CRcImagePanel *s_pRcAchItem;
static ColorButton *s_pRcAchItemButton;
static BitmapTGA *s_pRcAchLabel, *s_pRcAchLabelArmed;
static bool s_bRcAchArmed;
static int s_iRcAchArmedX, s_iRcAchArmedY;

// CGameMenu::CGameMenu: the entry (picture and button) at x, y
void RcAchMenu_Create( CGameMenu *pMenu, int x, int y, int wide, int tall )
{
	s_pRcAchMenu = pMenu;
	s_pRcAchLabel = RcAchLabel( 255, 255, 255 );
	s_pRcAchLabelArmed = RcAchLabel( 217, 0, 0 );

	s_pRcAchItem = new CRcImagePanel( s_pRcAchLabel );
	s_pRcAchItem->setParent( pMenu );
	s_pRcAchItem->setPos( x, y );
	s_pRcAchItem->setVisible( true );

	s_pRcAchItemButton = new ColorButton( "", x, y, wide, tall, false, true );
	s_pRcAchItemButton->setParent( pMenu );
	s_pRcAchItemButton->addActionSignal( new CRcAchHandler( RC_ACH_OPEN ) );
}

// CGameMenu::ResetButtonPositions_guess
void RcAchMenu_SetPos( int x, int y, int wide, int tall )
{
	if ( s_pRcAchItem )
		s_pRcAchItem->setPos( x, y );
	if ( s_pRcAchItemButton )
		s_pRcAchItemButton->setBounds( x, y, wide, tall );
}

// the menu shows or hides its entries (the custom campaign list and the modern look hide them)
void RcAchMenu_Show( bool bShow )
{
	if ( s_pRcAchItem )
		s_pRcAchItem->setVisible( bShow );
	if ( s_pRcAchItemButton )
		s_pRcAchItemButton->setVisible( bShow );
}

// CGameMenu::solve, each frame: the red picture and the shake under the cursor, as the menu's other entries
void RcAchMenu_Solve( void )
{
	if ( !s_pRcAchItemButton || !s_pRcAchItem )
		return;
	if ( s_pRcAchItemButton->isArmed() )
	{
		if ( !s_bRcAchArmed )
		{
			s_pRcAchItem->setImage( s_pRcAchLabelArmed );
			gEngfuncs.pfnPlaySoundByName( "ui/3d_rollover.wav", 0.5 );
			s_bRcAchArmed = true;
			s_pRcAchItem->getPos( s_iRcAchArmedX, s_iRcAchArmedY );
		}
		else
			s_pRcAchItem->setPos( s_iRcAchArmedX + gEngfuncs.pfnRandomLong( -3, 3 ), s_iRcAchArmedY );
	}
	else if ( s_bRcAchArmed )
	{
		s_pRcAchItem->setImage( s_pRcAchLabel );
		s_bRcAchArmed = false;
		if ( s_pRcAchMenu )
			s_pRcAchMenu->ResetButtonPositions_guess();
	}
}

// MsgGameMenu_guess: the menu comes back with every picture unlit
void RcAchMenu_Reset( void )
{
	if ( s_pRcAchItem && s_pRcAchLabel )
		s_pRcAchItem->setImage( s_pRcAchLabel );
	s_bRcAchArmed = false;
}

void RcAchieve_Init( void )
{
	RcAchLoadList();
	rc_achievement_popup = gEngfuncs.pfnRegisterVariable( "rc_achievement_popup", "1", FCVAR_ARCHIVE );
	gEngfuncs.pfnHookUserMsg( "RcAchieve", __MsgFunc_RcAchieve );
	gEngfuncs.pfnAddCommand( "rc_achieve_status", RcAchStatus_f );
	gEngfuncs.pfnAddCommand( "rc_achievements", RcAchMenu_Open );	// B564
#if !RC_ACHIEVE_OFFICIAL
	gEngfuncs.pfnAddCommand( "rc_achieve_test", RcAchTest_f );
#endif
}
