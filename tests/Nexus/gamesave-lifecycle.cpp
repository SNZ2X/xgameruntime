/* SPDX-License-Identifier: MIT
 * Persistent per-key save sessions and authoritative warm-upload baselines.
 * The closed in-memory transport and synthetic roots keep this independent of
 * HTTP, real accounts and real game saves. */

#define main transfer_fixture_main
#include "gamesave-transfer.cpp"
#undef main

struct open_op
{
    struct XGameSaveProvider *candidate;
    struct XGameSaveProvider *out;
    BOOL created, reentrant;
    HRESULT hr;
    HANDLE done;
};
static DWORD WINAPI open_thread( void *context )
{
    struct open_op *op = static_cast<open_op *>( context );
    op->hr = save_session_open( op->candidate, &op->created, &op->reentrant, &op->out );
    SetEvent( op->done );
    return 0;
}
static struct XGameSaveProvider *managed_candidate( const char *label, UINT64 xuid, const char *scid )
{
    char path[2048];
    snprintf( path, sizeof( path ), "%s\\sessions\\%s", root, label );
    struct XGameSaveProvider *provider =
        save_provider_alloc( reinterpret_cast<XUserHandle>( static_cast<UINT_PTR>( xuid ) ), xuid, scid, path,
                             &closedTransport );
    if ( provider ) provider->managed_auto = TRUE;
    return provider;
}
static HRESULT write_progress( struct XGameSaveProvider *provider, const char *value )
{
    XGameSaveContainer container = { provider, const_cast<char *>( "Save" ) };
    update_op op = { const_cast<char *>( "progress" ), ( BYTE * )value, strlen( value ), FALSE };
    XGameSaveUpdate update{};
    update.container = &container;
    update.count = 1;
    update.ops = &op;
    return submit_update( &update );
}
/* A cloud provider without a worker: submit stays local and queues one
 * snapshot, which is enough to model a concurrent game save during delete. */
static void prepare_unstarted_queue( struct XGameSaveProvider *provider )
{
    InitializeCriticalSection( &provider->cloud_cs );
    provider->upload_event = CreateEventW( NULL, FALSE, FALSE, NULL );
    CHECK( "lifecycle-unstarted-queue", provider->upload_event != NULL );
}
static void finish_unstarted_queue( struct XGameSaveProvider *provider )
{
    EnterCriticalSection( &provider->cs );
    cancel_pending_upload( provider, "Save" );
    LeaveCriticalSection( &provider->cs );
    if ( provider->upload_event ) CloseHandle( provider->upload_event );
    provider->upload_event = NULL;
    DeleteCriticalSection( &provider->cloud_cs );
}
static struct XGameSaveProvider *claim_ready( const char *label, UINT64 xuid, const char *scid,
                                              const char *check )
{
    BOOL created = FALSE, reentrant = FALSE;
    struct XGameSaveProvider *provider = managed_candidate( label, xuid, scid ), *out = NULL;
    CHECK( check, provider != NULL && save_session_open( provider, &created, &reentrant, &out ) == S_OK &&
                  created && !reentrant && out == provider );
    save_session_publish( provider );
    return provider;
}
static void coalesced_first_open( void )
{
    printf( "CASE coalesced concurrent first open and repeat logical close\n" );
    memset( &remote, 0, sizeof( remote ) );
    const unsigned closes = user_closes;
    BOOL created = FALSE, reentrant = FALSE;
    struct XGameSaveProvider *a = managed_candidate( "coalesce", 7, "SCID" ), *out = NULL;
    CHECK( "lifecycle-first-open", a && save_session_open( a, &created, &reentrant, &out ) == S_OK && created &&
                                      !reentrant && out == a );
    CHECK( "lifecycle-first-initializing", a->initializing && a->logical_refs == 1 );
    struct open_op op = { managed_candidate( "coalesce", 7, "SCID" ), NULL, FALSE, FALSE, E_FAIL,
                          CreateEventW( NULL, TRUE, FALSE, NULL ) };
    HANDLE opener = CreateThread( NULL, 0, open_thread, &op, 0, NULL );
    CHECK( "lifecycle-second-waits", WaitForSingleObject( op.done, 100 ) == WAIT_TIMEOUT );
    save_session_publish( a );
    CHECK( "lifecycle-second-joins", WaitForSingleObject( op.done, 5000 ) == WAIT_OBJECT_0 && op.hr == S_OK &&
                                        !op.created && !op.reentrant && op.out == a );
    CHECK( "lifecycle-second-reuses-one-session", a->logical_refs == 2 );
    CHECK( "lifecycle-candidate-discarded", user_closes == closes + 1 );
    close_provider( op.out );
    close_provider( a );
    CHECK( "lifecycle-close-keeps-session", a->logical_refs == 0 && a->managed && !a->upload_thread );
    CHECK( "lifecycle-close-keeps-user-and-no-http", user_closes == closes + 1 && remote.calls == 0 );
    CloseHandle( opener );
    CloseHandle( op.done );

    /* Same-thread reentry during cold initialization must not wait on itself
     * (the cold conflict flow can dispatch UI callbacks on that thread). */
    struct XGameSaveProvider *c = managed_candidate( "reentrant", 7, "REENTRANT" );
    CHECK( "lifecycle-reentrant-first", c && save_session_open( c, &created, &reentrant, &out ) == S_OK && created );
    struct XGameSaveProvider *nested = managed_candidate( "reentrant", 7, "REENTRANT" );
    CHECK( "lifecycle-reentrant-does-not-deadlock", save_session_open( nested, &created, &reentrant, &out ) == S_OK &&
                                                       !created && reentrant && out == nested );
    nested->managed = FALSE;
    nested->cloud = FALSE;
    close_provider( nested );
    CHECK( "lifecycle-local-reentrant-freed", user_closes == closes + 2 );
    save_session_publish( c );
    close_provider( c );
    CHECK( "lifecycle-reentrant-session-retained", c->managed && c->logical_refs == 0 );
}
static void identity_separation( void )
{
    printf( "CASE user, SCID and canonical root identity separation\n" );
    BOOL created = FALSE, reentrant = FALSE;
    struct XGameSaveProvider *user = claim_ready( "identity", 8, "SCID", "lifecycle-other-user" );
    struct XGameSaveProvider *scid = claim_ready( "identity", 7, "OTHER", "lifecycle-other-scid" );
    struct XGameSaveProvider *root_provider = claim_ready( "identity-other-root", 7, "SCID", "lifecycle-other-root" );
    CHECK( "lifecycle-identity-distinct", user != scid && scid != root_provider && user != root_provider );
    struct XGameSaveProvider *duplicate = managed_candidate( "identity-other-root", 7, "SCID" );
    struct XGameSaveProvider *out = NULL;
    CHECK( "lifecycle-same-key-reuses", save_session_open( duplicate, &created, &reentrant, &out ) == S_OK &&
                                          !created && !reentrant && out == root_provider && root_provider->logical_refs == 2 );
    close_provider( out );
    close_provider( root_provider );
    close_provider( scid );
    close_provider( user );
}
static void worker_survives_logical_close( void )
{
    printf( "CASE background worker survives logical close and explicit shutdown\n" );
    memset( &remote, 0, sizeof( remote ) );
    const unsigned closes = user_closes;
    struct XGameSaveProvider *provider = managed_candidate( "worker", 9, "WORKER" );
    BOOL created = FALSE, reentrant = FALSE;
    struct XGameSaveProvider *out = NULL;
    CHECK( "lifecycle-worker-open", provider && save_session_open( provider, &created, &reentrant, &out ) == S_OK &&
                                     created );
    provider->cloud = TRUE;
    strcpy( provider->base, "https://fixture.invalid" );
    seed( provider, "worker-progress", TRUE );
    start_uploads( provider );
    save_session_publish( provider );
    for ( unsigned spin = 0; spin < 100 && save_live_workers != 1; spin++ ) Sleep( 10 );
    CHECK( "lifecycle-worker-running", save_live_workers == 1 );
    remote.entered = CreateEventW( NULL, TRUE, FALSE, NULL );
    remote.resume = CreateEventW( NULL, TRUE, FALSE, NULL );
    EnterCriticalSection( &provider->cs );
    queue_upload( provider, "Save" );
    LeaveCriticalSection( &provider->cs );
    CHECK( "lifecycle-worker-in-flight", WaitForSingleObject( remote.entered, 5000 ) == WAIT_OBJECT_0 );
    ULONGLONG close_start = GetTickCount64();
    HANDLE closing = CreateThread( NULL, 0, close_on_thread, provider, 0, NULL );
    CHECK( "lifecycle-close-does-not-join", WaitForSingleObject( closing, 1000 ) == WAIT_OBJECT_0 &&
                                            GetTickCount64() - close_start < 500 );
    CHECK( "lifecycle-close-does-not-stop-worker", save_live_workers == 1 && provider->logical_refs == 0 );
    SetEvent( remote.resume );
    /* The worker held cloud_cs across the blocked request. Synchronize here
     * before reading fake server state: manifest PUT starts before unlock and
     * the final dirty-index acknowledgement, and is not a completion signal. */
    EnterCriticalSection( &provider->cloud_cs );
    LeaveCriticalSection( &provider->cloud_cs );
    CHECK( "lifecycle-close-then-upload-completes", remote.metadata_puts == 1 && !remote.locked );
    read_progress( provider, "worker-progress", FALSE );
    CHECK( "lifecycle-worker-survives", save_live_workers == 1 && provider->managed );
    CHECK( "lifecycle-worker-close-returned", WaitForSingleObject( closing, 5000 ) == WAIT_OBJECT_0 );
    CloseHandle( closing );
    CloseHandle( remote.entered );
    CloseHandle( remote.resume );
    remote.entered = remote.resume = NULL;
    CHECK( "lifecycle-owned-user-retained", user_closes == closes );

    unsigned calls = remote.calls;
    CHECK( "lifecycle-explicit-drain", nexus::DrainGameSaveSessions() == S_OK );
    CHECK( "lifecycle-drain-stops-worker", save_live_workers == 0 );
    CHECK( "lifecycle-drain-releases-user", user_closes > closes );
    CHECK( "lifecycle-drain-no-extra-http", remote.calls == calls );
    CHECK( "lifecycle-drain-retires-session", save_sessions == NULL && !save_sessions_draining );

    /* Explicit uninitialization retires the pinned key; a later initialize
     * builds a fresh session instead of resurrecting the freed user. */
    struct XGameSaveProvider *again = claim_ready( "reopen", 9, "WORKER", "lifecycle-reopen-after-drain" );
    unsigned after = user_closes;
    close_provider( again );
    CHECK( "lifecycle-reopen-close-local", user_closes == after && remote.calls == calls );
    CHECK( "lifecycle-reopen-drain", nexus::DrainGameSaveSessions() == S_OK && user_closes == after + 1 );
}
struct delete_op
{
    struct XGameSaveProvider *provider;
    HRESULT hr;
};
static DWORD WINAPI delete_thread( void *context )
{
    struct delete_op *op = static_cast<delete_op *>( context );
    op->hr = delete_container( op->provider, "Save" );
    return 0;
}
static void managed_delete_fences_concurrent_submit( void )
{
    printf( "CASE managed delete fences concurrent presence/absence\n" );
    memset( &remote, 0, sizeof( remote ) );
    remote.delete_entered = CreateEventW( NULL, TRUE, FALSE, NULL );
    remote.delete_resume = CreateEventW( NULL, TRUE, FALSE, NULL );

    /* Present at capture, recreated/updated during HTTP. */
    struct XGameSaveProvider *present = device( FALSE, "delete-present" );
    present->managed_auto = TRUE;
    seed( present, "before-delete", TRUE );
    prepare_unstarted_queue( present );
    struct delete_op present_op = { present, E_FAIL };
    HANDLE present_thread = CreateThread( NULL, 0, delete_thread, &present_op, 0, NULL );
    CHECK( "lifecycle-delete-present-blocked",
           present_thread && WaitForSingleObject( remote.delete_entered, 5000 ) == WAIT_OBJECT_0 );
    CHECK( "lifecycle-delete-present-concurrent-submit", write_progress( present, "during-delete" ) == S_OK );
    SetEvent( remote.delete_resume );
    CHECK( "lifecycle-delete-present-fenced", WaitForSingleObject( present_thread, 5000 ) == WAIT_OBJECT_0 &&
                                               present_op.hr == E_GS_CONTAINER_NOT_IN_SYNC );
    read_progress( present, "during-delete", TRUE );
    CHECK( "lifecycle-delete-present-queue-retained", present->uploads != NULL );
    finish_unstarted_queue( present );
    CloseHandle( present_thread );
    close_provider( present );

    /* Absent at capture, created during HTTP. */
    ResetEvent( remote.delete_entered );
    ResetEvent( remote.delete_resume );
    struct XGameSaveProvider *absent = device( FALSE, "delete-absent" );
    absent->managed_auto = TRUE;
    prepare_unstarted_queue( absent );
    struct delete_op absent_op = { absent, E_FAIL };
    HANDLE absent_thread = CreateThread( NULL, 0, delete_thread, &absent_op, 0, NULL );
    CHECK( "lifecycle-delete-absent-blocked",
           absent_thread && WaitForSingleObject( remote.delete_entered, 5000 ) == WAIT_OBJECT_0 );
    CHECK( "lifecycle-delete-absent-concurrent-submit", write_progress( absent, "created-during-delete" ) == S_OK );
    SetEvent( remote.delete_resume );
    CHECK( "lifecycle-delete-absent-fenced", WaitForSingleObject( absent_thread, 5000 ) == WAIT_OBJECT_0 &&
                                              absent_op.hr == E_GS_CONTAINER_NOT_IN_SYNC );
    read_progress( absent, "created-during-delete", TRUE );
    CHECK( "lifecycle-delete-absent-queue-retained", absent->uploads != NULL );
    finish_unstarted_queue( absent );
    CloseHandle( absent_thread );
    /* A creation before guard construction must not be adopted as the
     * version of an operation that initially observed absence. */
    container_state expected_absent{};
    save_version_guard absent_guard( absent, "Save", &expected_absent, FALSE );
    CHECK( "lifecycle-delete-pre-guard-creation-fenced", absent_guard.status() == E_GS_CONTAINER_NOT_IN_SYNC );
    close_provider( absent );

    CHECK( "lifecycle-delete-attempts", remote.deletes == 2 );
    CloseHandle( remote.delete_entered );
    CloseHandle( remote.delete_resume );
    remote.delete_entered = remote.delete_resume = NULL;
}
static void explicit_shutdown_and_bound( void )
{
    printf( "CASE explicit shutdown with live refs/in-flight init and bounded registry\n" );
    memset( &remote, 0, sizeof( remote ) );
    BOOL created = FALSE, reentrant = FALSE;
    struct XGameSaveProvider *out = NULL;

    struct XGameSaveProvider *live = managed_candidate( "shutdown-live", 7, "SHUTDOWN-LIVE" );
    CHECK( "lifecycle-shutdown-live-open", live && save_session_open( live, &created, &reentrant, &out ) == S_OK &&
                                           created && out == live );
    save_session_publish( live );
    CHECK( "lifecycle-shutdown-live-pending", nexus::DrainGameSaveSessions() == E_PENDING );
    CHECK( "lifecycle-shutdown-live-intact", live->managed && live->logical_refs == 1 && !save_sessions_draining );
    close_provider( live );
    CHECK( "lifecycle-shutdown-live-drained", nexus::DrainGameSaveSessions() == S_OK && save_sessions == NULL );

    struct XGameSaveProvider *in_flight = managed_candidate( "shutdown-init", 7, "SHUTDOWN-INIT" );
    CHECK( "lifecycle-shutdown-init-open", in_flight &&
                                           save_session_open( in_flight, &created, &reentrant, &out ) == S_OK && created );
    CHECK( "lifecycle-shutdown-init-pending", nexus::DrainGameSaveSessions() == E_PENDING && in_flight->initializing );
    save_session_publish( in_flight );
    close_provider( in_flight );
    CHECK( "lifecycle-shutdown-init-drained", nexus::DrainGameSaveSessions() == S_OK && save_sessions == NULL );

    struct XGameSaveProvider *keys[SAVE_MANAGED_SESSION_LIMIT];
    char label[64];
    for ( unsigned i = 0; i < SAVE_MANAGED_SESSION_LIMIT; i++ )
    {
        snprintf( label, sizeof( label ), "limited-%u", i );
        keys[i] = claim_ready( label, 7, label, "lifecycle-limit-create" );
        close_provider( keys[i] );
    }
    struct XGameSaveProvider *overflow = managed_candidate( "limited-overflow", 7, "LIMITED-OVERFLOW" );
    CHECK( "lifecycle-session-limit", save_session_open( overflow, &created, &reentrant, &out ) ==
                                          HRESULT_FROM_WIN32( ERROR_TOO_MANY_OPEN_FILES ) && !created );
    save_provider_discard( overflow );
    CHECK( "lifecycle-session-limit-drained", nexus::DrainGameSaveSessions() == S_OK && save_sessions == NULL );
}
static void warm_baseline_guard( void )
{
    printf( "CASE warm upload verifies authoritative remote baseline\n" );
    memset( &remote, 0, sizeof( remote ) );
    struct XGameSaveProvider *a = device( FALSE, "baseline" );
    a->managed_auto = TRUE;
    seed( a, "local-progress", TRUE );
    container_state state{};
    CHECK( "lifecycle-baseline-load", load_state( a, "Save", &state ) == S_OK );
    lstrcpynA( state.remote, "2026-10-20T12:00:00Z", sizeof( state.remote ) );
    CHECK( "lifecycle-baseline-persist", save_state( a, &state ) == S_OK );
    free_state( &state );
    strcpy( remote.metadata, "{\"atoms\":{}}" );
    strcpy( remote.time, "2026-10-21T12:00:00Z" );
    const unsigned puts = remote.metadata_puts, blobs = remote.blob_puts, calls = remote.calls;
    container_state changed{};
    CHECK( "lifecycle-baseline-changed-load", load_state( a, "Save", &changed ) == S_OK );
    CHECK( "lifecycle-baseline-changed-rejected", cloud_upload( a, &changed ) == E_GS_CONTAINER_NOT_IN_SYNC );
    CHECK( "lifecycle-baseline-changed-no-write", remote.metadata_puts == puts && remote.blob_puts == blobs );
    CHECK( "lifecycle-baseline-changed-dirty", changed.dirty && a->needs_reconcile );
    free_state( &changed );
    CHECK( "lifecycle-baseline-changed-authoritative-request", remote.calls > calls );
    read_progress( a, "local-progress", TRUE );

    /* Deferred state: a later autosave snapshot is not blindly replayed. */
    EnterCriticalSection( &a->cs );
    queue_upload( a, "Save" );
    LeaveCriticalSection( &a->cs );
    Sleep( 50 );
    CHECK( "lifecycle-deferred-no-retry-storm", remote.metadata_puts == puts && remote.blob_puts == blobs );
    read_progress( a, "local-progress", TRUE );
    close_provider( a );

    /* A container that appeared after our snapshot is not overwritten. */
    struct XGameSaveProvider *b = device( FALSE, "baseline-absent" );
    b->managed_auto = TRUE;
    seed( b, "never-uploaded", TRUE );
    remote.time[0] = 0;
    strcpy( remote.metadata, "{\"atoms\":{}}" );
    strcpy( remote.time, "2026-10-22T12:00:00Z" );
    container_state appeared{};
    CHECK( "lifecycle-absence-load", load_state( b, "Save", &appeared ) == S_OK && !appeared.remote[0] );
    unsigned absent_puts = remote.metadata_puts;
    CHECK( "lifecycle-absence-rejected", cloud_upload( b, &appeared ) == E_GS_CONTAINER_NOT_IN_SYNC &&
                                          remote.metadata_puts == absent_puts );
    free_state( &appeared );
    read_progress( b, "never-uploaded", TRUE );

    /* A deleted remote container is not recreated from a stale baseline. */
    container_state deleted{};
    CHECK( "lifecycle-deleted-load", load_state( b, "Save", &deleted ) == S_OK );
    lstrcpynA( deleted.remote, "2026-10-22T12:00:00Z", sizeof( deleted.remote ) );
    CHECK( "lifecycle-deleted-persist", save_state( b, &deleted ) == S_OK );
    free_state( &deleted );
    *remote.metadata = 0;
    *remote.time = 0;
    const unsigned deleted_puts = remote.metadata_puts;
    container_state vanished{};
    CHECK( "lifecycle-deleted-baseline-load", load_state( b, "Save", &vanished ) == S_OK );
    CHECK( "lifecycle-deleted-rejected", cloud_upload( b, &vanished ) == E_GS_CONTAINER_NOT_IN_SYNC &&
                                         remote.metadata_puts == deleted_puts );
    free_state( &vanished );
    CHECK( "lifecycle-deleted-dirty-retained", b->needs_reconcile );
    close_provider( b );

    /* A synchronous delete is still destructive, so it must prove the
     * authoritative baseline first and keep local data when it changed. */
    struct XGameSaveProvider *d = device( FALSE, "baseline-delete" );
    d->managed_auto = TRUE;
    seed( d, "delete-progress", TRUE );
    container_state delete_state{};
    CHECK( "lifecycle-delete-load", load_state( d, "Save", &delete_state ) == S_OK );
    lstrcpynA( delete_state.remote, "2026-10-20T12:00:00Z", sizeof( delete_state.remote ) );
    CHECK( "lifecycle-delete-persist", save_state( d, &delete_state ) == S_OK );
    free_state( &delete_state );
    remote.time[0] = 0;
    strcpy( remote.metadata, "{\"atoms\":{}}" );
    strcpy( remote.time, "2026-10-24T12:00:00Z" );
    const unsigned delete_puts = remote.metadata_puts;
    CHECK( "lifecycle-stale-delete-rejected", delete_container( d, "Save" ) == E_GS_CONTAINER_NOT_IN_SYNC &&
                                               remote.metadata_puts == delete_puts && *remote.metadata );
    read_progress( d, "delete-progress", TRUE );
    close_provider( d );

    /* Complete listings may carry unrelated atom objects without a savedgame
     * timestamp. Only the exact target needs a valid clientFileTime. */
    struct XGameSaveProvider *atom = device( FALSE, "baseline-atom" );
    atom->managed_auto = TRUE;
    seed( atom, "atom-progress", TRUE );
    container_state atom_state{};
    CHECK( "lifecycle-atom-load", load_state( atom, "Save", &atom_state ) == S_OK );
    lstrcpynA( atom_state.remote, "2026-10-20T12:00:00Z", sizeof( atom_state.remote ) );
    CHECK( "lifecycle-atom-persist", save_state( atom, &atom_state ) == S_OK );
    free_state( &atom_state );
    remote.listing_override =
        "{\"blobs\":[{\"fileName\":\"Save,savedgame\",\"displayName\":\"Save\","
        "\"clientFileTime\":\"2026-10-20T12:00:00Z\"},{\"fileName\":\"Other,binary\"}]}";
    const unsigned atom_puts = remote.metadata_puts;
    container_state atom_upload{};
    CHECK( "lifecycle-atom-load-upload", load_state( atom, "Save", &atom_upload ) == S_OK );
    CHECK( "lifecycle-unrelated-atom-accepted", cloud_upload( atom, &atom_upload ) == S_OK &&
                                                 remote.metadata_puts == atom_puts + 1 );
    free_state( &atom_upload );
    remote.listing_override = NULL;
    close_provider( atom );

    /* The exact target still requires an authoritative timestamp. */
    struct XGameSaveProvider *missing = device( FALSE, "baseline-missing-time" );
    missing->managed_auto = TRUE;
    seed( missing, "missing-time", TRUE );
    container_state missing_state{};
    CHECK( "lifecycle-missing-load", load_state( missing, "Save", &missing_state ) == S_OK );
    lstrcpynA( missing_state.remote, "2026-10-20T12:00:00Z", sizeof( missing_state.remote ) );
    CHECK( "lifecycle-missing-persist", save_state( missing, &missing_state ) == S_OK );
    free_state( &missing_state );
    remote.listing_override =
        "{\"blobs\":[{\"fileName\":\"Save,savedgame\",\"displayName\":\"Save\"},"
        "{\"fileName\":\"Other,binary\"}]}";
    const unsigned missing_puts = remote.metadata_puts;
    container_state missing_upload{};
    CHECK( "lifecycle-missing-load-upload", load_state( missing, "Save", &missing_upload ) == S_OK );
    CHECK( "lifecycle-target-timestamp-required", FAILED( cloud_upload( missing, &missing_upload ) ) &&
                                                   remote.metadata_puts == missing_puts && missing_upload.dirty );
    free_state( &missing_upload );
    remote.listing_override = NULL;
    close_provider( missing );

    /* Absence is still authoritative when only an unrelated atom is listed. */
    struct XGameSaveProvider *atom_absent = device( FALSE, "baseline-atom-absent" );
    atom_absent->managed_auto = TRUE;
    seed( atom_absent, "atom-absent", TRUE );
    remote.listing_override = "{\"blobs\":[{\"fileName\":\"Other,binary\"}]}";
    const unsigned absent_atom_puts = remote.metadata_puts;
    container_state atom_absent_state{};
    CHECK( "lifecycle-atom-absent-load", load_state( atom_absent, "Save", &atom_absent_state ) == S_OK );
    CHECK( "lifecycle-atom-absence-accepted", cloud_upload( atom_absent, &atom_absent_state ) == S_OK &&
                                              remote.metadata_puts == absent_atom_puts + 1 );
    free_state( &atom_absent_state );
    remote.listing_override = NULL;
    close_provider( atom_absent );

    /* The explicit force path remains a separate, intentionally destructive
     * operation and still writes when the caller explicitly asks for it. */
    struct XGameSaveProvider *forced = device( FALSE, "baseline-force" );
    seed( forced, "forced-progress", TRUE );
    strcpy( remote.metadata, "{\"atoms\":{}}" );
    strcpy( remote.time, "2026-10-23T12:00:00Z" );
    const unsigned forced_puts = remote.metadata_puts;
    container_state force_state{};
    CHECK( "lifecycle-force-load", load_state( forced, "Save", &force_state ) == S_OK );
    CHECK( "lifecycle-force-writes", cloud_upload( forced, &force_state, FALSE ) == S_OK &&
                                     remote.metadata_puts == forced_puts + 1 && !force_state.dirty );
    free_state( &force_state );
    close_provider( forced );
}
static void authorization_refresh( void )
{
    printf( "CASE long-lived session refreshes cached authorization\n" );
    memset( &remote, 0, sizeof( remote ) );
    struct XGameSaveProvider *a = device( FALSE, "auth-refresh" );
    a->managed_auto = TRUE;
    seed( a, "auth-progress", TRUE );
    free( a->auth );
    a->auth = strdup( "stale-process-token" );
    unsigned before = authorizations;
    container_state state{};
    CHECK( "lifecycle-auth-load", load_state( a, "Save", &state ) == S_OK );
    CHECK( "lifecycle-auth-upload", cloud_upload( a, &state ) == S_OK );
    CHECK( "lifecycle-auth-refreshed", authorizations > before && a->auth &&
                                       !strcmp( a->auth, "synthetic-not-a-token" ) );
    free_state( &state );
    close_provider( a );
}
/* Drive the real configured initializer with a closed transport, not an
 * already-constructed provider with cloud manually enabled by the fixture. */
class ConfiguredSaveTransport final : public SaveTransport
{
    static constexpr char base[] = "https://titlestorage.xboxlive.com/connectedstorage/users/xuid(661)/scids/661-fixture";
public:
    volatile LONG attempted = 0;
    HRESULT Authorization( XUserHandle user, const char *audience, char **auth ) override
    {
        InterlockedIncrement( &attempted );
        return closedTransport.Authorization( user, audience, auth );
    }
    HRESULT SignedRequest( XUserHandle user, const char *method, const char *url, const char *auth, const char *headers,
                           const void *body, DWORD length, DWORD *status, BYTE **output, SIZE_T *size ) override
    {
        InterlockedIncrement( &attempted );
        constexpr size_t len = sizeof( base ) - 1;
        if ( strncmp( url, base, len ) || ( url[len] && url[len] != '/' ) ) return E_ACCESSDENIED;
        char fixture[2048];
        if ( snprintf( fixture, sizeof( fixture ), "https://fixture.invalid%s", url + len ) >= sizeof( fixture ) )
            return E_INVALIDARG;
        return closedTransport.SignedRequest( user, method, fixture, auth, headers, body, length, status, output, size );
    }
    HRESULT DirectRequest( const WCHAR *method, const WCHAR *url, const WCHAR *headers, const void *body, DWORD length,
                           DWORD *status, BYTE **output, SIZE_T *size ) override
    {
        InterlockedIncrement( &attempted );
        return closedTransport.DirectRequest( method, url, headers, body, length, status, output, size );
    }
    void CloseUser( XUserHandle user ) override { user->Release(); }
};

static void configured_initializer_uses_cloud()
{
    printf( "CASE configured AUTO initializer downloads and uploads using the real lifecycle\n" );
    memset( &remote, 0, sizeof( remote ) );
    auto first_device = device( FALSE, "configured-first-device" );
    seed( first_device, "cloud-at-start", TRUE );
    CHECK( "lifecycle-configured-remote-seeded", cloud_sync( first_device ) == S_OK );
    close_provider( first_device );

    char previous[1024];
    DWORD length = GetEnvironmentVariableA( "LOCALAPPDATA", previous, sizeof( previous ) );
    if ( length >= sizeof( previous ) || !SetEnvironmentVariableA( "LOCALAPPDATA", root ) ) ExitProcess( 2 );
    ConfiguredSaveTransport transport;
    auto user = new XUser();
    user->ref = 1;
    user->xuid = 661;
    user->initDone = 1;
    user->initResult = S_OK;
    XGameSaveProviderHandle first = NULL, second = NULL;
    CHECK( "lifecycle-configured-has-package", GetSavePackageFamilyName() != NULL );
    HRESULT hr = initialize_provider( user, "661-fixture", &first, &transport );
    CHECK( "lifecycle-configured-initializes", hr == S_OK && first );
    if ( FAILED( hr ) || !first ) ExitProcess( 2 );
    CHECK( "lifecycle-configured-cloud-worker", first->cloud && first->managed_auto && first->upload_thread );
    CHECK( "lifecycle-configured-first-download", first->downloaded == 1 );
    read_progress( first, "cloud-at-start", FALSE );
    const unsigned calls = remote.calls;
    close_provider( first );
    hr = initialize_provider( user, "661-fixture", &second, &transport );
    CHECK( "lifecycle-configured-reopen-reuses", hr == S_OK && second == first );
    CHECK( "lifecycle-configured-reopen-no-http", remote.calls == calls );
    if ( FAILED( hr ) || !second ) ExitProcess( 2 );
    CHECK( "lifecycle-configured-autosave", write_progress( second, "new-autosave" ) == S_OK );
    close_provider( second );
    CHECK( "lifecycle-configured-shutdown", nexus::DrainGameSaveSessions() == S_OK );
    CHECK( "lifecycle-configured-upload-confirmed", remote.metadata_puts == 2 && remote.atoms == 2 &&
                                                   !strcmp( remote.bytes[1], "new-autosave" ) && remote.announced == 2 );
    CHECK( "lifecycle-configured-user-released", user->Release() == 0 );
    SetEnvironmentVariableA( "LOCALAPPDATA", length ? previous : NULL );
}

static void configured_initializer_stays_local()
{
    printf( "CASE configured XODUS_SAVE_SYNC=none stays local-only\n" );
    CHECK( "lifecycle-nosync-configured-package", GetSavePackageFamilyName() != NULL );
    if ( !SetEnvironmentVariableA( "LOCALAPPDATA", root ) ) ExitProcess( 2 );
    ConfiguredSaveTransport transport;
    auto user = new XUser();
    user->ref = 1;
    user->xuid = 661;
    user->initDone = 1;
    user->initResult = S_OK;
    XGameSaveProviderHandle provider = NULL;
    HRESULT hr = initialize_provider( user, "661-nosync", &provider, &transport );
    CHECK( "lifecycle-nosync-initializes", hr == S_OK && provider );
    if ( FAILED( hr ) || !provider ) ExitProcess( 2 );
    CHECK( "lifecycle-nosync-local-only", !provider->cloud && !provider->managed_auto && !provider->upload_thread );
    CHECK( "lifecycle-nosync-no-request-or-lock", !transport.attempted && !remote.calls && !provider->locked );
    CHECK( "lifecycle-nosync-first-save-local", write_progress( provider, "local-only" ) == S_OK );
    read_progress( provider, "local-only", TRUE );
    close_provider( provider );

    if ( !SetEnvironmentVariableA( "XODUS_SAVE_SYNC", "upload" ) ) ExitProcess( 2 );
    XGameSaveProviderHandle again = NULL;
    hr = initialize_provider( user, "661-nosync", &again, &transport );
    CHECK( "lifecycle-nosync-reopen-initializes", hr == S_OK && again );
    if ( FAILED( hr ) || !again ) ExitProcess( 2 );
    CHECK( "lifecycle-nosync-reopen-local", !again->cloud && !again->upload_thread );
    read_progress( again, "local-only", TRUE );
    close_provider( again );
    CHECK( "lifecycle-nosync-shutdown-no-upload", nexus::DrainGameSaveSessions() == S_OK &&
                                                 !transport.attempted && !remote.calls && !remote.metadata_puts );
    CHECK( "lifecycle-nosync-user-released", user->Release() == 0 );

    DefaultSaveTransport real;
    CHECK( "lifecycle-nosync-denies-save-authorization", real.Authorization( NULL, NULL, NULL ) == E_ACCESSDENIED );
    CHECK( "lifecycle-nosync-denies-signed-save-request",
           real.SignedRequest( NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL ) == E_ACCESSDENIED );
    CHECK( "lifecycle-nosync-denies-bounded-save-request",
           real.ReadAtomBounded( NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL ) == E_ACCESSDENIED );
    CHECK( "lifecycle-nosync-denies-direct-save-request",
           real.DirectRequest( NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL ) == E_ACCESSDENIED );
}

int main( int argc, char **argv )
{
    const bool local = argc == 2 && !strcmp( argv[1], "--local-only" );
    if ( argc != 1 && !local ) return 2;
    setvbuf( stdout, NULL, _IONBF, 0 );
    InitializeLogging();
    INITIALIZE_OPTIONS options{};
    options.isInlineConfig = TRUE;
    options.gameConfig = "<Game><Identity Name='Nexus.SaveLifecycleFixture' Publisher='CN=Fixture'/></Game>";
    CHECK( "lifecycle-config", nexus::InitializeGameConfiguration( &options ) == S_OK );
    char temp[1024];
    GetTempPathA( sizeof( temp ), temp );
    snprintf( root, sizeof( root ), "%snexus-lifecycle-%lu-%I64u", temp, GetCurrentProcessId(), GetTickCount64() );
    create_directories( root );
    if ( !SetEnvironmentVariableA( "XODUS_SAVE_SYNC", local ? "none" : "auto" ) ) return 2;
    if ( local ) configured_initializer_stays_local();
    else
    {
        configured_initializer_uses_cloud();
        coalesced_first_open();
        identity_separation();
        warm_baseline_guard();
        authorization_refresh();
        worker_survives_logical_close();
        managed_delete_fences_concurrent_submit();
        explicit_shutdown_and_bound();
    }
    printf( "CHECKS %u FAILURES %u\n", checks, failures );
    return failures ? 1 : 0;
}
