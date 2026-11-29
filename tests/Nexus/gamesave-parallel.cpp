// SPDX-License-Identifier: LGPL-2.1-or-later
#include <atomic>
#include "../../src/System/XGameSave.cpp"

static unsigned checks, failures;
#define CHECK( expr ) do { ++checks; if ( !( expr ) ) { ++failures; printf( "FAIL line %d: %s\n", __LINE__, #expr ); } } while ( 0 )

namespace
{
enum class Outcome { Success, Limit, Throttled, Cancelled, LimitAndError };
constexpr const char *firstTime = "2026-11-25T10:00:00Z", *laterTime = "2026-11-25T10:01:00Z";
constexpr const char *names[] = { "one", "two", "three" };
constexpr const char *content[] = { "alpha", "beta", "gamma" };

class ClosedTransport final : public SaveTransport
{
    HANDLE ready = CreateEventW( nullptr, TRUE, FALSE, nullptr );
    HANDLE secondDone = CreateEventW( nullptr, TRUE, FALSE, nullptr );
    static HRESULT reply( const char *text, DWORD *status, BYTE **out, SIZE_T *size )
    {
        *status = 200; *out = reinterpret_cast<BYTE *>( strdup( text ) ); *size = strlen( text );
        return *out ? S_OK : E_OUTOFMEMORY;
    }
    static int atom_index( const char *url )
    {
        const char *p = strrchr( url, '/' );
        return p && strlen( p ) == 6 && !strncmp( p, "/atom", 5 ) && p[5] >= '0' && p[5] <= '2' ? p[5] - '0' : -1;
    }
public:
    Outcome outcome = Outcome::Success;
    std::atomic<unsigned> active{}, entered{}, serial[3]{}, wrong{};
    bool valid() const { return ready && secondDone; }
    ~ClosedTransport() override { if ( ready ) CloseHandle( ready ); if ( secondDone ) CloseHandle( secondDone ); }
    void reset( Outcome next )
    {
        outcome = next; entered = 0; wrong = 0;
        for ( auto &count : serial ) count = 0;
        ResetEvent( ready ); ResetEvent( secondDone );
    }
    HRESULT Authorization( XUserHandle, const char *, char ** ) override { return E_ACCESSDENIED; }
    HRESULT DirectRequest( const WCHAR *, const WCHAR *, const WCHAR *, const void *, DWORD, DWORD *, BYTE **,
                           SIZE_T * ) override { return E_ACCESSDENIED; }
    void CloseUser( XUserHandle ) override {}
    HRESULT SignedRequest( XUserHandle, const char *method, const char *url, const char *, const char *, const void *,
                           DWORD, DWORD *status, BYTE **out, SIZE_T *size ) override
    {
        if ( strcmp( method, "GET" ) ) { ++wrong; return E_ACCESSDENIED; }
        if ( !strcmp( url, "https://fixture.invalid/Model,savedgame" ) )
            return reply( "{\"atoms\":{\"one\":\"atom0\",\"two\":\"atom1\",\"three\":\"atom2\"}}", status, out, size );
        const int i = atom_index( url );
        if ( i < 0 || active ) { ++wrong; return E_UNEXPECTED; }
        ++serial[i];
        return reply( outcome == Outcome::Limit || outcome == Outcome::Success ? content[i] : "new bytes", status, out, size );
    }
    bool SupportsBoundedAtomRead() const override { return true; }
    HRESULT ReadAtomBounded( XUserHandle, const char *url, const char *, const char *, SIZE_T limit, SRWLOCK *lock,
                             DWORD *status, BYTE **out, SIZE_T *size ) override
    {
        const int i = atom_index( url );
        if ( i < 0 || i >= 2 || limit != 8 * 1024 * 1024 || !lock ) { ++wrong; return E_UNEXPECTED; }
        struct active_scope
        {
            std::atomic<unsigned> &count;
            explicit active_scope( std::atomic<unsigned> &count ) : count( count ) { ++count; }
            ~active_scope() { --count; }
        } guard( active );
        if ( ++entered == 2 ) SetEvent( ready );
        if ( WaitForSingleObject( ready, 4000 ) != WAIT_OBJECT_0 ) { ++wrong; return E_ABORT; }
        if ( !i && WaitForSingleObject( secondDone, 4000 ) != WAIT_OBJECT_0 ) { ++wrong; return E_ABORT; }
        *status = 200; *out = nullptr; *size = 0;
        HRESULT hr;
        if ( !i && ( outcome == Outcome::Limit || outcome == Outcome::LimitAndError ) ) hr = NEXUS_HTTP_BODY_LIMIT;
        else if ( i && ( outcome == Outcome::Throttled || outcome == Outcome::LimitAndError ) ) { *status = 429; hr = S_OK; }
        else if ( !i && outcome == Outcome::Cancelled ) hr = E_ABORT;
        else hr = reply( outcome == Outcome::Success || outcome == Outcome::Limit ? content[i] : "new bytes", status, out, size );
        if ( i ) SetEvent( secondDone );
        return hr;
    }
};

bool intact( XGameSaveProvider &p, const char *time )
{
    container_state state{};
    bool ok = load_state( &p, "Model", &state ) == S_OK && state.count == 3 && !strcmp( state.remote, time );
    for ( unsigned i = 0; i < 3 && ok; ++i )
    {
        char atom[8], path[2048]; BYTE *bytes = nullptr; SIZE_T n = 0;
        snprintf( atom, sizeof( atom ), "atom%u", i );
        auto entry = find_blob( &state, names[i] );
        ok = entry && !strcmp( entry->atom, atom ) && entry->size == strlen( content[i] ) &&
             blob_path( &p, "Model", names[i], path, sizeof( path ) ) &&
             read_file( path, &bytes, &n ) == S_OK && n == strlen( content[i] ) && !memcmp( bytes, content[i], n );
        free( bytes );
    }
    free_state( &state );
    return ok;
}

void exercise( BOOL files )
{
    char path[MAX_PATH];
    ClosedTransport transport;
    CHECK( transport.valid() );
    const auto len = GetTempPathA( ARRAY_SIZE( path ), path );
    CHECK( len && len < ARRAY_SIZE( path ) );
    if ( !transport.valid() || !len || len >= ARRAY_SIZE( path ) ) return;
    XGameSaveProvider provider{};
    provider.files = files; provider.transport = &transport;
    strcpy( provider.base, "https://fixture.invalid" );
    snprintf( provider.root, sizeof( provider.root ), "%snexus-parallel-save-%lu-%llu-%u", path,
              GetCurrentProcessId(), static_cast<unsigned long long>( GetTickCount64() ), files );
    const BOOL created = CreateDirectoryA( provider.root, nullptr );
    CHECK( created );
    if ( !created ) return;
    InitializeCriticalSection( &provider.cs );
    auto pull = [&]( const char *time, const container_state *expected ) {
        return files ? files_cloud_download( &provider, "Model", "Model", time, expected, !!expected )
                     : cloud_download( &provider, "Model", "Model", time, expected, !!expected );
    };
    CHECK( pull( firstTime, nullptr ) == S_OK );
    CHECK( transport.entered == 2 && transport.active == 0 && transport.wrong == 0 );
    CHECK( transport.serial[0] == 0 && transport.serial[1] == 0 && transport.serial[2] == 1 );
    CHECK( intact( provider, firstTime ) );

    for ( const auto mode : { Outcome::Throttled, Outcome::Cancelled, Outcome::LimitAndError, Outcome::Limit } )
    {
        transport.reset( mode );
        container_state before{};
        CHECK( load_state( &provider, "Model", &before ) == S_OK );
        const auto hr = pull( laterTime, &before );
        free_state( &before );
        CHECK( hr == ( mode == Outcome::Limit ? S_OK : mode == Outcome::Cancelled ? E_ABORT : E_FAIL ) );
        CHECK( transport.entered == 2 && transport.active == 0 && transport.wrong == 0 );
        CHECK( transport.serial[0] == ( mode == Outcome::Limit ? 1 : 0 ) );
        CHECK( transport.serial[1] == 0 );
        CHECK( transport.serial[2] == ( mode == Outcome::Limit ? 1 : 0 ) );
        CHECK( intact( provider, mode == Outcome::Limit ? laterTime : firstTime ) );
    }
    DeleteCriticalSection( &provider.cs );
    delete_directory( provider.root );
}
}

int main()
{
    InitializeLogging();
    exercise( FALSE );
    exercise( TRUE );
    printf( "CHECKS %u FAILURES %u\n", checks, failures );
    return failures != 0;
}
