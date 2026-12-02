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

void RcAchieve_Frame( void )
{
	if ( !gViewPort )
		return;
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

void RcAchieve_Init( void )
{
	RcAchLoadList();
	rc_achievement_popup = gEngfuncs.pfnRegisterVariable( "rc_achievement_popup", "1", FCVAR_ARCHIVE );
	gEngfuncs.pfnHookUserMsg( "RcAchieve", __MsgFunc_RcAchieve );
	gEngfuncs.pfnAddCommand( "rc_achieve_status", RcAchStatus_f );
#if !RC_ACHIEVE_OFFICIAL
	gEngfuncs.pfnAddCommand( "rc_achieve_test", RcAchTest_f );
#endif
}
