/* SPDX-License-Identifier: MIT
 * Account-free fixtures and real IXPackage ABI. No account, license or save API.
 * Disk installation records never establish ownership. */
#define INITGUID
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <new>
#include <libxml/xmlerror.h>
#include "../../src/System/XPackage.cpp"
#include <xstore.h>

static unsigned checks, failures, visits, expected;
static BOOL stop_early, recurse;
static WCHAR folder[MAX_PATH];
static const char *main_config = "<Game><Identity Name=\"Nexus.Base\" Publisher=\"CN=Probe\"/>"
                                 "<StoreId>B00000000001</StoreId><RelatedProducts><RelatedProduct>B00000000002</"
                                 "RelatedProduct></RelatedProducts></Game>";
#define CHECK( name, test )                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        ++checks;                                                                                                      \
        if ( !( test ) )                                                                                               \
        {                                                                                                              \
            ++failures;                                                                                                \
            printf( "FAIL %s line=%d\n", name, __LINE__ );                                                             \
        }                                                                                                              \
    } while ( 0 )

static void write_text( const WCHAR *path, const char *text )
{
    HANDLE file = CreateFileW( path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL );
    DWORD written;
    CHECK( "fixture-open", file != INVALID_HANDLE_VALUE );
    if ( file == INVALID_HANDLE_VALUE ) return;
    CHECK( "fixture-write", WriteFile( file, text, strlen( text ), &written, NULL ) && written == strlen( text ) );
    CloseHandle( file );
}

static void configure( const char *text )
{
    INITIALIZE_OPTIONS options{};
    options.isInlineConfig = TRUE;
    options.gameConfig = text;
    CHECK( "config-xml", nexus::InitializeGameConfiguration( &options ) == S_OK );
}

static void fixture( const WCHAR *name, const char *identity, const char *id, const char *parent, const char *parent_id,
                     UINT guid, BOOL game )
{
    WCHAR root[MAX_PATH], file[MAX_PATH], layout[80];
    char config[4096], manifest[4096], dependency[512] = "", allowed[256] = "";
    content_join( folder, name, root );
    CreateDirectoryW( root, NULL );
    if ( !game )
    {
        snprintf( dependency, sizeof( dependency ), "<MainPackageDependency Name=\"%s\"/>", parent );
        snprintf( allowed, sizeof( allowed ), "<AllowedProducts><AllowedProduct>%s</AllowedProduct></AllowedProducts>",
                  parent_id );
    }
    snprintf( config, sizeof( config ),
              "<Game><Identity Name=\"%s\" Publisher=\"CN=Probe\" Version=\"1.2.3.4\"/>"
              "<StoreId>%s</StoreId><ShellVisuals DefaultDisplayName=\"Campaign &amp; More\" "
              "Description=\"Description\" PublisherDisplayName=\"Publisher\"/>"
              "%s<DesktopRegistration>%s</DesktopRegistration>%s</Game>",
              identity, id, allowed, dependency, game ? "<Executables/>" : "" );
    snprintf( manifest, sizeof( manifest ),
              "<Package xmlns:uap4=\"urn:probe\"><Identity Name=\"%s\" Publisher=\"CN=Probe\" Version=\"1.2.3.4\"/>"
              "<Dependencies>%s</Dependencies>%s</Package>",
              identity, dependency, game ? "<Applications/>" : "" );
    content_join( root, L"MicrosoftGame.Config", file );
    write_text( file, config );
    content_join( root, L"appxmanifest.xml", file );
    write_text( file, manifest );
    swprintf( layout, 80, L"layout_%08x-1111-2222-3333-444444444444.xml", guid );
    content_join( root, layout, file );
    write_text( file,
                "<Package><Chunk Id=\"Registration\"><FileGroup SourcePath=\".\" Include=\"MicrosoftGame.Config\"/>"
                "<FileGroup SourcePath=\".\" Include=\"*.png\"/></Chunk></Package>" );
    content_join( root, L"logo.png", file );
    write_text( file, "synthetic payload, not a game" );
}

static BOOLEAN WINAPI visit( void *context, const XPackageDetails *details )
{
    ( void )context;
    CHECK( "record-kind", details->kind == XPackageKind::Content );
    CHECK( "record-installed", !details->installing );
    CHECK( "record-index", details->index == visits );
    CHECK( "record-count", details->count == expected );
    CHECK( "record-store", content_id( details->storeId ) );
    CHECK( "record-identifier", strlen( details->packageIdentifier ) == 32 );
    CHECK( "record-version", details->version.major == 1 && details->version.minor == 2 &&
                                 details->version.build == 3 && details->version.revision == 4 );
    CHECK( "record-xml-entities", !strcmp( details->displayName, "Campaign & More" ) );
    visits++;
    if ( recurse )
    {
        unsigned saved = visits;
        BOOL saved_stop = stop_early;
        recurse = FALSE;
        visits = 0;
        stop_early = TRUE;
        CHECK( "reentrant-enumerate",
               enumerate_content_packages( XPackageEnumerationScope::ThisOnly, NULL, visit ) == S_OK && visits == 1 );
        visits = saved;
        stop_early = saved_stop;
    }
    return !stop_early;
}

static void enumerate( XPackageEnumerationScope scope, unsigned count, BOOL stop )
{
    expected = count;
    visits = 0;
    stop_early = stop;
    CHECK( "enumerate-success", enumerate_content_packages( scope, NULL, visit ) == S_OK );
    CHECK( "enumerate-count", visits == ( stop && count ? 1 : count ) );
}

static void helpers( void )
{
    XVersion version;
    char identifier[33];
    WCHAR path[MAX_PATH], file[MAX_PATH];
    struct content_package *package =
        static_cast<std::remove_reference_t<decltype( package )>>( calloc( 1, sizeof( *package ) ) );
    CHECK( "store-id-valid", content_id( "B00000000001" ) );
    CHECK( "store-id-invalid", !content_id( "b00000000001" ) && !content_id( "invalid" ) );
    CHECK( "version-valid", content_version( "65535.2.3.4", &version ) && version.major == 65535 );
    CHECK( "version-overflow", !content_version( "65536.0.0.0", &version ) );
    CHECK( "version-trailing", !content_version( "1.2.3.4x", &version ) );
    CHECK( "version-short", !content_version( "1.2.3", &version ) );
    CHECK( "layout-guid", content_layout_id( L"layout_12345678-1234-5678-9abc-123456789abc.xml", identifier ) &&
                              strlen( identifier ) == 32 );
    CHECK( "layout-guid-invalid", !content_layout_id( L"layout_bad.xml", identifier ) );
    CHECK( "source-traversal", !content_relative( "../escape", FALSE ) && !content_relative( "a/../escape", TRUE ) );
    CHECK( "source-absolute", !content_relative( "C:\\escape", FALSE ) && !content_relative( "/escape", FALSE ) );
    CHECK( "source-relative", content_relative( ".", FALSE ) && content_relative( "*.png", TRUE ) );
    fixture( L"own-one", "Nexus.Dlc.One", "D00000000001", "Nexus.Base", "B00000000001", 1, FALSE );
    fixture( L"own-two", "Nexus.Dlc.Two", "D00000000002", "Nexus.Base", "B00000000001", 2, FALSE );
    fixture( L"related-base", "Nexus.Related", "B00000000002", NULL, NULL, 3, TRUE );
    fixture( L"related-dlc", "Nexus.Related.Dlc", "D00000000003", "Nexus.Related", "B00000000002", 4, FALSE );
    fixture( L"other-base", "Nexus.Other", "B00000000003", NULL, NULL, 5, TRUE );
    fixture( L"other-dlc", "Nexus.Other.Dlc", "D00000000004", "Nexus.Other", "B00000000003", 6, FALSE );
    fixture( L"orphan", "Nexus.Orphan", "D00000000005", "Nexus.Missing", "B00000000004", 7, FALSE );
    configure( main_config );
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", folder );
    enumerate( XPackageEnumerationScope::ThisOnly, 2, FALSE );
    enumerate( XPackageEnumerationScope::ThisAndRelated, 3, FALSE );
    enumerate( XPackageEnumerationScope::ThisPublisher, 4, FALSE );
    enumerate( XPackageEnumerationScope::ThisOnly, 2, TRUE );
    CHECK( "lookup-installed", content_query_identifier( "D00000000001", sizeof( identifier ), identifier ) == S_OK &&
                                   !strcmp( identifier, "00000001111122223333444444444444" ) );
    CHECK( "lookup-related", content_query_identifier( "D00000000003", sizeof( identifier ), identifier ) == S_OK &&
                                 !strcmp( identifier, "00000004111122223333444444444444" ) );
    CHECK( "lookup-unknown",
           content_query_identifier( "D00000000099", sizeof( identifier ), identifier ) == E_INVALIDARG &&
               !identifier[0] );
    CHECK( "lookup-unrelated",
           content_query_identifier( "D00000000004", sizeof( identifier ), identifier ) == E_INVALIDARG &&
               !identifier[0] );
    CHECK( "lookup-null-store", content_query_identifier( NULL, sizeof( identifier ), identifier ) == E_INVALIDARG );
    CHECK( "lookup-null-output",
           content_query_identifier( "D00000000001", sizeof( identifier ), NULL ) == E_INVALIDARG );
    CHECK( "lookup-short", content_query_identifier( "D00000000001", sizeof( identifier ) - 1, identifier ) ==
                                   E_NOT_SUFFICIENT_BUFFER &&
                               !identifier[0] );
    CHECK( "reverse-installed", xpackage_query_content_store( "00000001111122223333444444444444", sizeof( identifier ),
                                                              identifier ) == S_OK &&
                                    !strcmp( identifier, "D00000000001" ) );
    CHECK( "reverse-missing", xpackage_query_content_store( "00000099111122223333444444444444", sizeof( identifier ),
                                                            identifier ) == E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER &&
                                  !identifier[0] );
    CHECK( "reverse-invalid", xpackage_query_content_store( "bad", sizeof( identifier ), identifier ) == E_INVALIDARG );
    CHECK( "reverse-short", xpackage_query_content_store( "00000001111122223333444444444444", 12, identifier ) ==
                                E_NOT_SUFFICIENT_BUFFER );
    fixture( L"ambiguous", "Nexus.Dlc.Duplicate", "D00000000001", "Nexus.Base", "B00000000001", 8, FALSE );
    CHECK( "lookup-ambiguous",
           content_query_identifier( "D00000000001", sizeof( identifier ), identifier ) == E_INVALIDARG &&
               !identifier[0] );
    content_join( folder, L"ambiguous", path );
    content_join( path, L"MicrosoftGame.Config", file );
    DeleteFileW( file );
    recurse = TRUE;
    enumerate( XPackageEnumerationScope::ThisOnly, 2, TRUE );
    content_join( folder, L"own-one", path );
    CHECK( "valid-real-shape", content_load( path, package ) && package->content );
    content_join( path, L"logo.png", file );
    DeleteFileW( file );
    CHECK( "missing-payload-rejected", !content_load( path, package ) );
    write_text( file, "payload" );
    content_join( path, L"appxmanifest.xml", file );
    write_text( file, "<Package><Identity Name=\"Wrong\"/></Package>" );
    CHECK( "identity-mismatch-rejected", !content_load( path, package ) );
    fixture( L"own-one", "Nexus.Dlc.One", "D00000000001", "Nexus.Base", "B00000000001", 1, FALSE );
    content_join( path, L"MicrosoftGame.Config", file );
    write_text( file, "<!DOCTYPE Game [<!ENTITY fake 'bad'>]><Game>&fake;</Game>" );
    CHECK( "dtd-rejected", !content_load( path, package ) );
    fixture( L"own-one", "Nexus.Dlc.One", "D00000000001", "Nexus.Base", "B00000000001", 1, FALSE );
    /* Same physical package reachable through two roots must enumerate once. */
    {
        WCHAR roots[MAX_PATH * 2 + 2];
        swprintf( roots, ARRAY_SIZE( roots ), L"%ls;%ls", folder, path );
        SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", roots );
        enumerate( XPackageEnumerationScope::ThisOnly, 2, FALSE );
    }
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", L"relative/path" );
    CHECK( "relative-root-rejected",
           enumerate_content_packages( XPackageEnumerationScope::ThisOnly, NULL, visit ) == E_INVALIDARG );
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", folder );
    free( package );
}

static void chunk_order( IXPackageImpl *package, const char *id, HRESULT installed )
{
    XPackageChunkSelector selectors[4]{}, before[4], bad{};
    selectors[0].type = XPackageChunkSelectorType::Chunk;
    selectors[0].chunkId = 123;
    selectors[1].type = XPackageChunkSelectorType::Language;
    selectors[1].language = "en-US;fr-FR";
    selectors[2].type = XPackageChunkSelectorType::Tag;
    selectors[2].tag = "Campaign";
    selectors[3].type = XPackageChunkSelectorType::Feature;
    selectors[3].feature = "Campaign";
    memcpy( before, selectors, sizeof( before ) );
    CHECK( "chunks-installed-selection",
           ( package )->XPackageChangeChunkInstallOrder( id, 4, selectors ) == installed );
    CHECK( "chunks-zero-selectors", ( package )->XPackageChangeChunkInstallOrder( id, 0, NULL ) == installed );
    CHECK( "chunks-no-input-mutation", !memcmp( before, selectors, sizeof( before ) ) );
    CHECK( "chunks-null-array", ( package )->XPackageChangeChunkInstallOrder( id, 1, NULL ) == E_INVALIDARG );
    CHECK( "chunks-null-id", ( package )->XPackageChangeChunkInstallOrder( NULL, 4, selectors ) == E_INVALIDARG );
    CHECK( "chunks-empty-id", ( package )->XPackageChangeChunkInstallOrder( "", 3, selectors ) == E_INVALIDARG );
    CHECK( "chunks-malformed-id",
           ( package )->XPackageChangeChunkInstallOrder( "not-a-package", 4, selectors ) == E_INVALIDARG );
    CHECK( "chunks-nonhex-id", ( package )->XPackageChangeChunkInstallOrder( "z0000001111122223333444444444444", 4,
                                                                             selectors ) == E_INVALIDARG );
    CHECK( "chunks-unknown-id",
           ( package )->XPackageChangeChunkInstallOrder( "00000099111122223333444444444444", 4, selectors ) ==
               E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER );
    CHECK( "chunks-unrelated-id",
           ( package )->XPackageChangeChunkInstallOrder( "00000006111122223333444444444444", 4, selectors ) ==
               E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER );
    bad.type = ( XPackageChunkSelectorType )99;
    CHECK( "chunks-invalid-kind", ( package )->XPackageChangeChunkInstallOrder( id, 1, &bad ) == E_INVALIDARG );
    bad.type = XPackageChunkSelectorType::Tag;
    CHECK( "chunks-null-tag", ( package )->XPackageChangeChunkInstallOrder( id, 1, &bad ) == E_INVALIDARG );
    bad.tag = "";
    CHECK( "chunks-empty-tag", ( package )->XPackageChangeChunkInstallOrder( id, 1, &bad ) == E_INVALIDARG );
    bad.type = XPackageChunkSelectorType::Feature;
    bad.feature = NULL;
    CHECK( "chunks-null-feature", ( package )->XPackageChangeChunkInstallOrder( id, 1, &bad ) == E_INVALIDARG );
    bad.type = XPackageChunkSelectorType::Language;
    CHECK( "chunks-null-language", ( package )->XPackageChangeChunkInstallOrder( id, 1, &bad ) == E_INVALIDARG );
}

static void current_child( const WCHAR *executable, BOOL missing, BOOL knownGame = TRUE )
{
    STARTUPINFOW startup = { 0 };
    PROCESS_INFORMATION process = { 0 };
    WCHAR command[MAX_PATH + 64];
    DWORD code = 99, wait;
    startup.cb = sizeof( startup );
    swprintf( command, ARRAY_SIZE( command ), L"\"%ls\" --chunks-%ls %ls", executable,
              missing ? L"missing" : L"current", knownGame ? L"--kind-game" : L"--kind-unknown" );
    CHECK( "chunks-child-start",
           CreateProcessW( executable, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process ) );
    if ( !process.hProcess ) return;
    wait = WaitForSingleObject( process.hProcess, 15000 );
    CHECK( "chunks-child-finished", wait == WAIT_OBJECT_0 );
    if ( wait != WAIT_OBJECT_0 ) TerminateProcess( process.hProcess, 77 );
    GetExitCodeProcess( process.hProcess, &code );
    CHECK( "chunks-child-pass", code == 0 );
    CloseHandle( process.hProcess );
    CloseHandle( process.hThread );
}

static void current_fixtures( void )
{
    WCHAR root[MAX_PATH], nested[MAX_PATH], executable[MAX_PATH], original[MAX_PATH], file[MAX_PATH];
    fixture( L"current-base", "Nexus.Base", "B00000000001", NULL, NULL, 9, TRUE );
    content_join( folder, L"current-base", root );
    content_join( root, L"Binaries", nested );
    CreateDirectoryW( nested, NULL );
    content_join( nested, L"chunks.exe", executable );
    CHECK( "chunks-self-path", GetModuleFileNameW( NULL, original, MAX_PATH ) );
    CHECK( "chunks-self-copy", CopyFileW( original, executable, TRUE ) );
    current_child( executable, FALSE );
    content_join( root, L"logo.png", file );
    DeleteFileW( file );
    current_child( executable, TRUE );
    write_text( file, "payload" );
    content_join( root, L"layout_00000009-1111-2222-3333-444444444444.xml", file );
    write_text( file, "<invalid/>" );
    current_child( executable, TRUE );
    fixture( L"current-base", "Nexus.Base", "B00000000001", NULL, NULL, 9, TRUE );
    content_join( root, L"appxmanifest.xml", file );
    write_text( file, "<Package><Identity Name=\"Wrong\"/></Package>" );
    current_child( executable, TRUE, FALSE );
}

static void actual_runtime( const char *child, BOOL knownGame = TRUE )
{
    struct options
    {
        UINT32 tag;
        BOOL is_inline;
        const char *config;
    } options = { 1, TRUE, main_config };
    HMODULE module = LoadLibraryW( L"xgameruntime.dll" );
    HRESULT( WINAPI * initialize )( ULONG, ULONG, char, const void * );
    HRESULT( WINAPI * query )( REFCLSID, REFIID, void ** );
    IXPackageImpl *package = NULL;
    IXStoreImpl *store = NULL;
    char identifier[35];
    CHECK( "runtime-load", module != NULL );
    if ( !module ) return;
    initialize = reinterpret_cast<decltype( initialize )>( GetProcAddress( module, "InitializeApiImplEx2" ) );
    query = reinterpret_cast<decltype( query )>( GetProcAddress( module, "QueryApiImpl" ) );
    CHECK( "runtime-exports", initialize && query );
    if ( !initialize || !query ) return;
    CHECK( "runtime-initialize", initialize( 0, 0, 0, &options ) == S_OK );
    CHECK( "runtime-query", query( CLSID_XPackageImpl, IID_IXPackageImpl, ( void ** )&package ) == S_OK && package );
    if ( !package ) return;
    if ( child )
    {
        IXPackageImpl4 *latest = nullptr;
        CHECK( "runtime-current-kind-interface",
               package->QueryInterface( __uuidof( IXPackageImpl4 ), reinterpret_cast<void **>( &latest ) ) == S_OK &&
                   latest );
        if ( latest )
        {
            XPackageKind kind = XPackageKind::PublisherContent;
            // Package type is independent of chunk completeness. A real base
            // manifest remains Game when payload is missing; a foreign manifest
            // must not be classified as the current game.
            const auto kindResult = latest->XPackageGetKind( "00000009111122223333444444444444", &kind );
            printf( "KIND result=%08lx knownGame=%u kind=%u\n", kindResult, knownGame, static_cast<UINT32>( kind ) );
            CHECK( "runtime-current-kind-actual",
                   kindResult == ( knownGame ? S_OK : E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER ) &&
                       ( !knownGame || kind == XPackageKind::Game ) );
            latest->Release();
        }

        chunk_order( package, "00000009111122223333444444444444",
                     !strcmp( child, "--chunks-current" ) ? S_OK : E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER );
        ( package )->Release();
        return;
    }
    IXPackageImpl *legacy = nullptr;
    CHECK( "runtime-query-package-class-as-iid", query( CLSID_XPackageImpl, CLSID_XPackageImpl,
           reinterpret_cast<void **>( &legacy ) ) == S_OK && legacy == package );
    if ( legacy ) legacy->Release();
    IUnknown *unknown = nullptr;
    CHECK( "runtime-query-package-iunknown", query( CLSID_XPackageImpl, IID_IUnknown,
           reinterpret_cast<void **>( &unknown ) ) == S_OK && unknown );
    if ( unknown ) unknown->Release();
    void *unrelated = package;
    CHECK( "runtime-query-package-unrelated-iid-rejected", query( CLSID_XPackageImpl, IID_IXStoreImpl,
           &unrelated ) == E_NOINTERFACE && !unrelated );
    CHECK( "runtime-query-package-legacy-null-output-rejected", query( CLSID_XPackageImpl, CLSID_XPackageImpl,
           nullptr ) == E_POINTER );
    chunk_order( package, "00000001111122223333444444444444", S_OK );
    {
        WCHAR root[MAX_PATH], file[MAX_PATH];
        XPackageChunkSelector selector{};
        selector.type = XPackageChunkSelectorType::Chunk;
        CHECK( "chunks-related-installed", ( package )->XPackageChangeChunkInstallOrder(
                                               "00000004111122223333444444444444", 1, &selector ) == S_OK );
        selector.chunkId = 0xffffffff;
        CHECK( "chunks-unscheduled-ignored", ( package )->XPackageChangeChunkInstallOrder(
                                                 "00000001111122223333444444444444", 1, &selector ) == S_OK );
        content_join( folder, L"own-one", root );
        content_join( root, L"logo.png", file );
        DeleteFileW( file );
        CHECK( "chunks-content-missing-file",
               ( package )->XPackageChangeChunkInstallOrder( "00000001111122223333444444444444", 1, &selector ) ==
                   E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER );
        write_text( file, "payload" );
    }
    IXPackageImpl4 *latest = nullptr;
    CHECK( "runtime-content-kind-interface",
           package->QueryInterface( __uuidof( IXPackageImpl4 ), reinterpret_cast<void **>( &latest ) ) == S_OK &&
               latest );
    if ( latest )
    {
        XPackageKind kind = XPackageKind::Game;
        CHECK( "runtime-content-kind-actual",
               latest->XPackageGetKind( "00000001111122223333444444444444", &kind ) == S_OK &&
                   kind == XPackageKind::Content );
        IXThreadingImpl *threads = NULL;
        CHECK( "runtime-mount-ui-threading", query( CLSID_XThreadingImpl, IID_IXThreadingImpl,
                                                     ( void ** )&threads ) == S_OK && threads );
        if ( threads )
        {
            XAsyncBlock async{};
            HRESULT hr = latest->XPackageMountWithUiAsync( "00000001111122223333444444444444", &async );
            CHECK( "runtime-mount-ui-native-start", hr == S_OK );
            if ( hr == S_OK )
            {
                CHECK( "runtime-mount-ui-no-user-status", threads->XAsyncGetStatus( &async, TRUE ) ==
                                                        E_GAMEUSER_USER_NOT_FOUND );
                XPackageMountHandle mount = ( XPackageMountHandle )1;
                CHECK( "runtime-mount-ui-no-user-result", latest->XPackageMountWithUiResult( &async, &mount ) ==
                                                          E_GAMEUSER_USER_NOT_FOUND && !mount );
            }
            threads->Release();
        }
        latest->Release();
    }
    WCHAR mount_root[MAX_PATH], mount_layout[MAX_PATH];
    content_join( folder, L"own-one", mount_root );
    content_join( mount_root, L"layout_00000001-1111-2222-3333-444444444444.xml", mount_layout );
    write_text( mount_layout, "<Package><Chunk><FileGroup SourcePath=\".\" Include=\"MicrosoftGame.Config\" DestinationPath=\"\\\"/>"
        "<FileGroup SourcePath=\".\" Include=\"*.png\" DestinationPath=\"\\\"/></Chunk></Package>" );
    content_package mount_content{};
    package_mount_plan mount_mapping;
    CHECK( "runtime-mount-source-projection-valid", content_load( mount_root, &mount_content ) &&
        package_mount_read_plan( mount_content, mount_mapping ) == S_OK && mount_mapping.files.size() == 2 );
    // A deliberately invalid bridge configuration fails before socket creation.
    // This exercises the production mount/license path without an account or a
    // service, and must never be treated as proof of an owned DLC.
    char absent_transport[65];
    CHECK( "runtime-mount-no-inherited-transport", !GetEnvironmentVariableA( "XODUS_BRIDGE_PORT", absent_transport, sizeof( absent_transport ) ) &&
        !GetEnvironmentVariableA( "XODUS_BRIDGE_KEY", absent_transport, sizeof( absent_transport ) ) );
    CHECK( "runtime-mount-closed-transport", SetEnvironmentVariableA( "XODUS_BRIDGE_PORT", "0" ) &&
        SetEnvironmentVariableA( "XODUS_BRIDGE_KEY", "0000000000000000000000000000000000000000000000000000000000000000" ) );
    XPackageMountHandle no_license = ( XPackageMountHandle )1;
    HRESULT mount_error = package->XPackageMountLegacy( "00000001111122223333444444444444", &no_license );
    printf( "MOUNT_NO_LICENSE hr=%08lx\n", mount_error );
    CHECK( "runtime-mount-no-license-no-handle", mount_error == E_INVALIDARG && !no_license );
    CHECK( "runtime-mount-restores-transport", SetEnvironmentVariableA( "XODUS_BRIDGE_PORT", NULL ) &&
        SetEnvironmentVariableA( "XODUS_BRIDGE_KEY", NULL ) );
    SIZE_T invalid_size = 123;
    CHECK( "runtime-mount-foreign-size", package->XPackageGetMountPathSize( ( XPackageMountHandle )1, &invalid_size ) == E_INVALIDARG && !invalid_size );
    char invalid_path[8] = "keep";
    CHECK( "runtime-mount-foreign-path", package->XPackageGetMountPath( ( XPackageMountHandle )1, sizeof( invalid_path ), invalid_path ) == E_INVALIDARG && !invalid_path[0] );
    package->XPackageCloseMountHandle( ( XPackageMountHandle )1 );
    expected = 2;
    visits = 0;
    stop_early = FALSE;
    CHECK( "runtime-enumerate", ( package )->XPackageEnumeratePackages(
                                    XPackageKind::Content, XPackageEnumerationScope::ThisOnly, NULL, visit ) == S_OK );
    CHECK( "runtime-content-count", visits == 2 );
    CHECK( "runtime-null-callback",
           ( package )->XPackageEnumeratePackages( XPackageKind::Content, XPackageEnumerationScope::ThisOnly, NULL,
                                                   NULL ) == E_INVALIDARG );
    CHECK( "runtime-invalid-kind",
           ( package )->XPackageEnumeratePackages( ( XPackageKind )99, XPackageEnumerationScope::ThisOnly, NULL,
                                                   visit ) == E_INVALIDARG );
    CHECK( "runtime-invalid-scope",
           ( package )->XPackageEnumeratePackages( XPackageKind::Content, ( XPackageEnumerationScope )99, NULL,
                                                   visit ) == E_INVALIDARG );
    ( package )->Release();
    CHECK( "runtime-store-query", query( CLSID_XStoreImpl, IID_IXStoreImpl, ( void ** )&store ) == S_OK && store );
    if ( store )
    {
        memset( identifier, '!', sizeof( identifier ) );
        CHECK( "runtime-store-package-id",
               ( store )->XStoreQueryPackageIdentifier( "D00000000001", 33, identifier + 1 ) == S_OK );
        CHECK( "runtime-store-package-value", !strcmp( identifier + 1, "00000001111122223333444444444444" ) );
        CHECK( "runtime-store-buffer-guards", identifier[0] == '!' && identifier[34] == '!' );
        CHECK( "runtime-store-package-unknown",
               ( store )->XStoreQueryPackageIdentifier( "D00000000099", 33, identifier + 1 ) == E_INVALIDARG &&
                   !identifier[1] );
        CHECK( "runtime-store-package-short", ( store )->XStoreQueryPackageIdentifier(
                                                  "D00000000001", 32, identifier + 1 ) == E_NOT_SUFFICIENT_BUFFER );
        CHECK( "runtime-store-package-null",
               ( store )->XStoreQueryPackageIdentifier( NULL, 33, identifier + 1 ) == E_INVALIDARG );
        CHECK( "runtime-store-current-not-installed",
               ( store )->XStoreQueryPackageIdentifier( "B00000000001", 33, identifier + 1 ) == E_INVALIDARG );
        ( store )->Release();
    }
}

struct mount_fixture_license
{
    BOOL active = TRUE;
    unsigned closes = 0;
};
static BOOL mount_fixture_valid( void *context ) { return ( ( mount_fixture_license * )context )->active; }
static void mount_fixture_close( void *context ) { ++( ( mount_fixture_license * )context )->closes; }
static package_mount_right mount_fixture_right( mount_fixture_license &license )
{
    return { &license, mount_fixture_valid, mount_fixture_close };
}
static BOOL mount_fixture_bytes( const std::wstring &path, const char *expected )
{
    HANDLE file = CreateFileW( path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, 0, NULL );
    if ( file == INVALID_HANDLE_VALUE ) return FALSE;
    char bytes[128]{}; DWORD size = 0;
    BOOL ok = ReadFile( file, bytes, sizeof( bytes ) - 1, &size, NULL ) && size == strlen( expected ) &&
        !memcmp( bytes, expected, size );
    CloseHandle( file ); return ok;
}
static const content_package *ui_fixture_package;
static mount_fixture_license *ui_fixture_license;
static HANDLE ui_worker_entered, ui_worker_continue;
static LONG ui_verify_calls;
static UINT64 ui_first_xuid, ui_next_xuid;

static HRESULT ui_fixture_verify( UINT64 *xuid )
{
    *xuid = InterlockedIncrement( &ui_verify_calls ) == 1 ? ui_first_xuid : ui_next_xuid;
    return *xuid ? S_OK : E_ACCESSDENIED;
}

static HRESULT ui_fixture_mount( const char *identifier, XPackageMountHandle *out )
{
    if ( strcmp( identifier, ui_fixture_package->identifier ) ) return E_INVALIDARG;
    if ( ui_worker_entered )
    {
        SetEvent( ui_worker_entered );
        if ( WaitForSingleObject( ui_worker_continue, 10000 ) != WAIT_OBJECT_0 ) return E_FAIL;
    }
    return package_mount_create( *ui_fixture_package, mount_fixture_right( *ui_fixture_license ), out );
}

struct ui_fixture_completion
{
    unsigned calls = 0;
    HRESULT result = E_PENDING;
    XPackageMountHandle mount = NULL;
    BOOL revoke_before_result = FALSE;
    BOOL sign_out_before_result = FALSE;
};

static void CALLBACK ui_fixture_callback( XAsyncBlock *async )
{
    auto completion = static_cast<ui_fixture_completion *>( async->context );
    ++completion->calls;
    if ( completion->revoke_before_result ) ui_fixture_license->active = FALSE;
    if ( completion->sign_out_before_result ) ui_next_xuid = 0;
    completion->result = package_mount_ui_result( async, &completion->mount );
}

static void test_mount_ui( const content_package &package )
{
    IXPackageImpl4 *api = static_cast<IXPackageImpl4 *>( GetPackageInterface() );
    XAsyncBlock invalid{};
    XPackageMountHandle mount = ( XPackageMountHandle )1;
    CHECK( "mount-ui-invalid-id", api->XPackageMountWithUiAsync( "invalid", &invalid ) == E_INVALIDARG );
    CHECK( "mount-ui-null-block", api->XPackageMountWithUiAsync( package.identifier, NULL ) == E_INVALIDARG );
    CHECK( "mount-ui-null-result", api->XPackageMountWithUiResult( &invalid, NULL ) == E_INVALIDARG );
    CHECK( "mount-ui-null-result-block", api->XPackageMountWithUiResult( NULL, &mount ) == E_INVALIDARG && !mount );
    IXThreadingImpl *threads = NULL;
    HRESULT hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threads );
    CHECK( "mount-ui-threading", SUCCEEDED( hr ) && threads );
    if ( !threads ) return;
    XTaskQueueHandle queue = NULL;
    hr = threads->XTaskQueueCreate( XTaskQueueDispatchMode::Manual, XTaskQueueDispatchMode::Manual, &queue );
    CHECK( "mount-ui-queue", SUCCEEDED( hr ) && queue );
    if ( !queue ) { threads->Release(); return; }
    /* Force a worker reference to outlive result retrieval. Rejection must
     * retire the projection even though provider cleanup cannot destroy the
     * context until the worker returns from XAsyncComplete. */
    for ( const bool revoke : { false, true } )
    {
        mount_fixture_license license;
        auto *context = new package_mount_async;
        context->threading = threads;
        threads->AddRef();
        InterlockedIncrement( &context->refs ); /* Outstanding worker reference. */
        context->xuid = 7;
        context->verify = ui_fixture_verify;
        ui_verify_calls = 1;
        ui_next_xuid = revoke ? 7 : 0;
        const HRESULT created = package_mount_create( package, mount_fixture_right( license ), &context->mount );
        CHECK( "mount-ui-rejection-fixture-created", created == S_OK && context->mount );
        if ( SUCCEEDED( created ) && context->mount )
        {
            license.active = !revoke;
            const XPackageMountHandle rejected = context->mount;
            XPackageMountHandle output = NULL;
            XAsyncProviderData data{};
            data.context = context;
            data.buffer = &output;
            data.bufferSize = sizeof( output );
            CHECK( "mount-ui-rejection-with-worker-ref", package_mount_async_provider( XAsyncOp::GetResult, &data ) == E_ACCESSDENIED && !output );
            CHECK( "mount-ui-rejection-retires-before-worker-release", license.closes == 1 && !context->mount );
            SIZE_T size = 0;
            CHECK( "mount-ui-rejected-handle-retired", package_mount_path_size( rejected, &size ) == E_INVALIDARG );
        }
        package_mount_async_release( context );
        package_mount_async_release( context );
        CHECK( "mount-ui-rejection-releases-license-once", license.closes == 1 );
    }
    ui_fixture_package = &package;
    enum scenario { success, switched_user, no_identity, cancel_early, cancel_running,
                    no_runtime_user, no_license, revoked, signed_out, scenario_count };
    for ( unsigned mode = 0; mode < scenario_count; ++mode )
    {
        /* The fixture supplies a signed-in identity, not an age group. Rights
         * and user continuity still gate success independently. */
        mount_fixture_license license;
        license.active = mode != no_license;
        ui_fixture_license = &license;
        ui_verify_calls = 0;
        ui_first_xuid = mode == no_identity ? 0 : 7;
        ui_next_xuid = mode == switched_user ? 8 : 7;
        ui_worker_entered = mode == cancel_running ? CreateEventW( NULL, TRUE, FALSE, NULL ) : NULL;
        ui_worker_continue = mode == cancel_running ? CreateEventW( NULL, TRUE, FALSE, NULL ) : NULL;
        ui_fixture_completion completion;
        completion.revoke_before_result = mode == revoked;
        completion.sign_out_before_result = mode == signed_out;
        XAsyncBlock async{};
        async.queue = queue;
        async.context = &completion;
        async.callback = ui_fixture_callback;
        if ( mode == no_runtime_user ) hr = api->XPackageMountWithUiAsync( package.identifier, &async );
        else
        {
            auto *context = new package_mount_async;
            context->threading = threads;
            threads->AddRef();
            strcpy( context->identifier, package.identifier );
            context->verify = ui_fixture_verify;
            context->mount_package = ui_fixture_mount;
            hr = threads->XAsyncBegin( &async, context, &package_mount_ui_identity, "fixture", package_mount_async_provider );
            if ( FAILED( hr ) ) package_mount_async_release( context );
        }
        CHECK( "mount-ui-start", hr == S_OK );
        if ( SUCCEEDED( hr ) )
        {
            if ( mode == cancel_early ) threads->XAsyncCancel( &async );
            const BOOL did_work = threads->XTaskQueueDispatch( queue, XTaskQueuePort::Work, 10000 );
            CHECK( "mount-ui-work-dispatched", did_work );
            if ( !did_work ) exit( 1 ); /* Avoid destroying a live async fixture on timeout. */
            if ( mode == cancel_running )
            {
                CHECK( "mount-ui-worker-entered", WaitForSingleObject( ui_worker_entered, 10000 ) == WAIT_OBJECT_0 );
                threads->XAsyncCancel( &async );
                SetEvent( ui_worker_continue );
            }
            CHECK( "mount-ui-callback-deferred", !completion.calls );
            const BOOL did_complete = threads->XTaskQueueDispatch( queue, XTaskQueuePort::Completion, 10000 );
            CHECK( "mount-ui-completion-dispatched", did_complete );
            if ( !did_complete ) exit( 1 );
            CHECK( "mount-ui-one-callback", completion.calls == 1 );
            if ( mode == success )
            {
                SIZE_T size = 0;
                CHECK( "mount-ui-handle-transferred", completion.result == S_OK && completion.mount &&
                       api->XPackageGetMountPathSize( completion.mount, &size ) == S_OK && size > 1 );
                CHECK( "mount-ui-result-consumed", FAILED( api->XPackageMountWithUiResult( &async, &mount ) ) && !mount );
                api->XPackageCloseMountHandle( completion.mount );
                CHECK( "mount-ui-license-closed-on-handle-close", license.closes == 1 );
            }
            else
            {
                const HRESULT expected = mode == no_runtime_user ? E_GAMEUSER_USER_NOT_FOUND :
                                         mode == cancel_early || mode == cancel_running ? E_ABORT : E_ACCESSDENIED;
                const bool owns_right = mode == switched_user || mode == cancel_running ||
                                        mode == no_license || mode == revoked || mode == signed_out;
                CHECK( "mount-ui-error-no-handle", completion.result == expected && !completion.mount );
                CHECK( "mount-ui-error-cleans-projection", license.closes == ( owns_right ? 1u : 0u ) );
            }
        }
        if ( ui_worker_entered ) CloseHandle( ui_worker_entered );
        if ( ui_worker_continue ) CloseHandle( ui_worker_continue );
    }
    threads->XTaskQueueCloseHandle( queue );
    threads->Release();
}

/* This mode is driven by the native broker integration test with externally
 * prepared fictional package data and a real host workspace. The fixture
 * supplies rights solely to exercise the exact production projection code. */
static void test_hosted_projection()
{
    WCHAR root[MAX_PATH];
    const DWORD root_len = GetEnvironmentVariableW( L"NEXUS_TEST_DLC_ROOT", root, MAX_PATH );
    CHECK( "hosted-dlc-test-root", root_len && root_len < MAX_PATH );
    if ( !root_len || root_len >= MAX_PATH ) return;
    content_package package{};
    const bool loaded = content_load( root, &package ) && package.content;
    CHECK( "hosted-dlc-content-loaded", loaded );
    if ( !loaded ) return;
    XPackageMountHandle mount = NULL;
    mount_fixture_license denied;
    denied.active = FALSE;
    CHECK( "hosted-dlc-denied-before-projection", package_mount_create( package, mount_fixture_right( denied ), &mount ) == E_ACCESSDENIED &&
           !mount && denied.closes == 1 );
    mount_fixture_license license;
    CHECK( "hosted-dlc-mount", package_mount_create( package, mount_fixture_right( license ), &mount ) == S_OK && mount );
    if ( !mount ) return;
    package_mount_owner owner{ package_mount_acquire( mount ) };
    CHECK( "hosted-dlc-did-not-copy", owner.p && owner.p->projection.value != INVALID_SOCKET );
    if ( !owner.p ) { package_mount_close( mount ); return; }
    std::wstring path = owner.p->directory;
    SIZE_T size = 0;
    char api_path[MAX_PATH * 4];
    CHECK( "hosted-dlc-api-returns-live-path", package_mount_path_size( mount, &size ) == S_OK && size > 1 &&
           package_mount_path( mount, sizeof( api_path ), api_path ) == S_OK && strlen( api_path ) + 1 == size );
    WCHAR original[MAX_PATH];
    content_join( root, L"Stalker2\\Plugins\\gamefeatures\\S2_DLC1\\Content\\Paks\\WinGDK\\data.pak", original );
    const std::wstring file = path + L"\\Stalker2\\Plugins\\gamefeatures\\S2_DLC1\\Content\\Paks\\WinGDK\\data.pak";
    CHECK( "hosted-dlc-read-mapped", mount_fixture_bytes( file, "hosted payload" ) );
    CHECK( "hosted-dlc-unmapped-hidden", GetFileAttributesW( ( path + L"\\appxmanifest.xml" ).c_str() ) == INVALID_FILE_ATTRIBUTES );
    const DWORD attributes = GetFileAttributesW( file.c_str() );
    CHECK( "hosted-dlc-file-is-ordinary-readonly", attributes != INVALID_FILE_ATTRIBUTES &&
           ( attributes & FILE_ATTRIBUTE_READONLY ) && !( attributes & FILE_ATTRIBUTE_REPARSE_POINT ) );
    HANDLE data = CreateFileW( file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL );
    HANDLE mapping = data != INVALID_HANDLE_VALUE ? CreateFileMappingW( data, NULL, PAGE_READONLY, 0, 0, NULL ) : NULL;
    void *bytes = mapping ? MapViewOfFile( mapping, FILE_MAP_READ, 0, 0, 14 ) : NULL;
    CHECK( "hosted-dlc-memory-map", bytes && !memcmp( bytes, "hosted payload", 14 ) );
    if ( bytes ) UnmapViewOfFile( bytes );
    if ( mapping ) CloseHandle( mapping );
    if ( data != INVALID_HANDLE_VALUE ) CloseHandle( data );
    HANDLE write = CreateFileW( file.c_str(), GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL );
    CHECK( "hosted-dlc-existing-asset-protected", write == INVALID_HANDLE_VALUE );
    if ( write != INVALID_HANDLE_VALUE ) CloseHandle( write );
    write_text( ( path + L"\\session-write.bin" ).c_str(), "temporary session output" );
    CHECK( "hosted-dlc-new-session-file", mount_fixture_bytes( path + L"\\session-write.bin", "temporary session output" ) );
    CHECK( "hosted-dlc-new-file-not-in-install", GetFileAttributesW( ( std::wstring( root ) + L"\\session-write.bin" ).c_str() ) == INVALID_FILE_ATTRIBUTES );
    license.active = FALSE;
    size = 1;
    CHECK( "hosted-dlc-expired-license-no-path", package_mount_path_size( mount, &size ) == E_ACCESSDENIED && !size );
    package_mount_release( owner.p );
    owner.p = NULL;
    package_mount_close( mount );
    CHECK( "hosted-dlc-closed-original-intact", mount_fixture_bytes( original, "hosted payload" ) && license.closes == 1 );
    CHECK( "hosted-dlc-close-unpublishes-view", GetFileAttributesW( path.c_str() ) == INVALID_FILE_ATTRIBUTES );
}

static void test_mount_projection()
{
    configure( main_config );
    fixture( L"mount-content", "Nexus.Mount", "D00000000009", "Nexus.Base", "B00000000001", 0x30, FALSE );
    WCHAR root[MAX_PATH], source[MAX_PATH], path[MAX_PATH], layout[MAX_PATH];
    content_join( folder, L"mount-content", root );
    content_join( root, L"SRC", source );
    CHECK( "mount-source-directory", CreateDirectoryW( source, NULL ) );
    content_join( source, L"alpha.dat", path ); write_text( path, "alpha content" );
    content_join( source, L"beta.dat", path ); write_text( path, "beta content" );
    content_join( root, L"Extras", source );
    CHECK( "mount-extra-directory", CreateDirectoryW( source, NULL ) );
    content_join( source, L"gamma.dat", path ); write_text( path, "gamma content" );
    content_join( root, L"layout_00000030-1111-2222-3333-444444444444.xml", layout );
    const char *mapping = "<Package><Chunk Id=\"1000\"><FileGroup SourcePath=\"SRC\" Include=\"*.dat\" DestinationPath=\"\\Data\"/>"
        "<FileGroup SourcePath=\"Extras\" Include=\"gamma.dat\" DestinationPath=\"\\Data\"/></Chunk></Package>";
    write_text( layout, mapping );
    content_package package{};
    CHECK( "mount-valid-content", content_load( root, &package ) && package.content );
    package_mount_plan plan;
    CHECK( "mount-plan-projects-groups", package_mount_read_plan( package, plan ) == S_OK &&
        plan.groups == 2 && plan.files.size() == 3 );
    CHECK( "mount-plan-preserves-source-names", plan.destinations.count( L"Data\\alpha.dat" ) &&
        plan.destinations.count( L"Data\\beta.dat" ) && plan.destinations.count( L"Data\\gamma.dat" ) );
    mount_fixture_license unmanaged;
    XPackageMountHandle unmanaged_mount = ( XPackageMountHandle )1;
    CHECK( "mount-unmanaged-copy-refused", package_mount_create( package, mount_fixture_right( unmanaged ),
        &unmanaged_mount ) == E_NOTIMPL && !unmanaged_mount && unmanaged.closes == 1 );
    WCHAR workspace[MAX_PATH];
    content_join( folder, L"mount-workspace", workspace );
    CHECK( "mount-managed-workspace-created", CreateDirectoryW( workspace, NULL ) );
    CHECK( "mount-managed-workspace-published", SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", workspace ) );
    test_mount_ui( package );
    mount_fixture_license first, second;
    XPackageMountHandle mount = NULL, other = NULL;
    CHECK( "mount-create-private-view", package_mount_create( package, mount_fixture_right( first ), &mount ) == S_OK && mount );
    CHECK( "mount-second-independent-view", package_mount_create( package, mount_fixture_right( second ), &other ) == S_OK && other && mount != other );
    if ( mount && other )
    {
        IXPackageImpl *api = GetPackageInterface();
        SIZE_T size = 0;
        CHECK( "mount-size-includes-terminator", api->XPackageGetMountPathSize( mount, &size ) == S_OK && size > 1 && size < MAX_PATH * 4 );
        std::vector<char> buffer( size + 2, '!' );
        CHECK( "mount-small-buffer-refused", api->XPackageGetMountPath( mount, size - 1, buffer.data() + 1 ) == E_NOT_SUFFICIENT_BUFFER &&
            buffer[0] == '!' && !buffer[1] && buffer[size] == '!' );
        CHECK( "mount-path-buffer-guards", api->XPackageGetMountPath( mount, size, buffer.data() + 1 ) == S_OK &&
            buffer[0] == '!' && !buffer[size] && buffer[size+1] == '!' );
        WCHAR wide[MAX_PATH];
        CHECK( "mount-path-utf8", MultiByteToWideChar( CP_UTF8, MB_ERR_INVALID_CHARS, buffer.data() + 1, -1, wide, MAX_PATH ) > 0 );
        std::wstring view = wide;
        CHECK( "mount-view-under-managed-root", view.rfind( std::wstring( workspace ) + L"\\", 0 ) == 0 );
        CHECK( "mount-view-not-original-root", CompareStringOrdinal( root, -1, view.c_str(), -1, TRUE ) != CSTR_EQUAL );
        CHECK( "mount-alpha-mapped", mount_fixture_bytes( view + L"\\Data\\alpha.dat", "alpha content" ) );
        CHECK( "mount-beta-mapped", mount_fixture_bytes( view + L"\\Data\\beta.dat", "beta content" ) );
        CHECK( "mount-groups-merged", mount_fixture_bytes( view + L"\\Data\\gamma.dat", "gamma content" ) );
        CHECK( "mount-physical-source-hidden", GetFileAttributesW( ( view + L"\\SRC" ).c_str() ) == INVALID_FILE_ATTRIBUTES );
        CHECK( "mount-unmapped-metadata-hidden", GetFileAttributesW( ( view + L"\\MicrosoftGame.Config" ).c_str() ) == INVALID_FILE_ATTRIBUTES );
        CHECK( "mount-assets-readonly", GetFileAttributesW( ( view + L"\\Data\\alpha.dat" ).c_str() ) & FILE_ATTRIBUTE_READONLY );
        HANDLE write = CreateFileW( ( view + L"\\Data\\alpha.dat" ).c_str(), GENERIC_WRITE, FILE_SHARE_READ,
            NULL, OPEN_EXISTING, 0, NULL );
        CHECK( "mount-write-denied", write == INVALID_HANDLE_VALUE );
        if ( write != INVALID_HANDLE_VALUE ) CloseHandle( write );
        char other_path[MAX_PATH * 4];
        CHECK( "mount-independent-path", package_mount_path( other, sizeof( other_path ), other_path ) == S_OK &&
            strcmp( other_path, buffer.data() + 1 ) );
        HANDLE original_file = CreateFileW( ( std::wstring( root ) + L"\\SRC\\alpha.dat" ).c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL );
        HANDLE projected_file = CreateFileW( ( view + L"\\Data\\alpha.dat" ).c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL );
        BY_HANDLE_FILE_INFORMATION original_info{}, projected_info{};
        BOOL inspected = original_file != INVALID_HANDLE_VALUE && projected_file != INVALID_HANDLE_VALUE &&
            GetFileInformationByHandle( original_file, &original_info ) && GetFileInformationByHandle( projected_file, &projected_info );
        CHECK( "mount-projection-not-a-hardlink", inspected && ( original_info.dwVolumeSerialNumber != projected_info.dwVolumeSerialNumber ||
            original_info.nFileIndexHigh != projected_info.nFileIndexHigh || original_info.nFileIndexLow != projected_info.nFileIndexLow ) );
        if ( original_file != INVALID_HANDLE_VALUE ) CloseHandle( original_file );
        if ( projected_file != INVALID_HANDLE_VALUE ) CloseHandle( projected_file );
        CHECK( "mount-cleanup-fixture-link", CreateSymbolicLinkW( ( view + L"\\outside-link" ).c_str(),
            ( std::wstring( root ) + L"\\SRC" ).c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE ) );
        first.active = FALSE;
        size = 99;
        CHECK( "mount-expired-license-no-path-size", api->XPackageGetMountPathSize( mount, &size ) == E_ACCESSDENIED && !size );
        char denied[16] = "sentinel";
        CHECK( "mount-expired-license-no-path", api->XPackageGetMountPath( mount, sizeof( denied ), denied ) == E_ACCESSDENIED && !denied[0] );
        api->XPackageCloseMountHandle( mount );
        CHECK( "mount-close-removes-private-view", GetFileAttributesW( view.c_str() ) == INVALID_FILE_ATTRIBUTES && first.closes == 1 );
        CHECK( "mount-close-keeps-other-view", package_mount_path( other, sizeof( other_path ), other_path ) == S_OK && !second.closes );
        api->XPackageCloseMountHandle( mount );
        CHECK( "mount-close-idempotent", first.closes == 1 );
        package_mount_close( other );
        CHECK( "mount-second-license-closed", second.closes == 1 );
    }
    else
    {
        package_mount_close( mount ); package_mount_close( other );
    }
    SIZE_T absent = 123;
    CHECK( "mount-foreign-size-refused", package_mount_path_size( ( XPackageMountHandle )1, &absent ) == E_INVALIDARG && !absent );
    char absent_path[8] = "keep";
    CHECK( "mount-foreign-path-refused", package_mount_path( ( XPackageMountHandle )1, sizeof( absent_path ), absent_path ) == E_INVALIDARG && !absent_path[0] );
    package_mount_close( ( XPackageMountHandle )1 );
    CHECK( "mount-original-alpha-preserved", mount_fixture_bytes( std::wstring( root ) + L"\\SRC\\alpha.dat", "alpha content" ) );
    CHECK( "mount-original-gamma-preserved", mount_fixture_bytes( std::wstring( root ) + L"\\Extras\\gamma.dat", "gamma content" ) );
    CHECK( "mount-original-not-made-readonly", !( GetFileAttributesW( ( std::wstring( root ) + L"\\SRC\\alpha.dat" ).c_str() ) & FILE_ATTRIBUTE_READONLY ) );
    mount_fixture_license unowned; unowned.active = FALSE;
    mount = ( XPackageMountHandle )1;
    CHECK( "mount-unowned-rejected", package_mount_create( package, mount_fixture_right( unowned ), &mount ) == E_ACCESSDENIED && !mount && unowned.closes == 1 );
    content_package base = package; base.content = FALSE;
    mount_fixture_license base_right;
    CHECK( "mount-game-package-rejected", package_mount_create( base, mount_fixture_right( base_right ), &mount ) == E_ACCESSDENIED && !mount && base_right.closes == 1 );
    std::wstring normalized;
    CHECK( "mount-logical-root", package_mount_relative( "\\", TRUE, normalized ) && normalized.empty() );
    CHECK( "mount-logical-subdirectory", package_mount_relative( "\\Data\\Maps", TRUE, normalized ) && normalized == L"Data\\Maps" );
    CHECK( "mount-destination-traversal-rejected", !package_mount_relative( "\\..\\outside", TRUE, normalized ) );
    CHECK( "mount-drive-destination-rejected", !package_mount_relative( "C:\\outside", TRUE, normalized ) );
    CHECK( "mount-unc-destination-rejected", !package_mount_relative( "\\\\server\\share", TRUE, normalized ) );
    CHECK( "mount-trailing-dot-rejected", !package_mount_relative( "Data.\\x", TRUE, normalized ) );
    CHECK( "mount-source-traversal-rejected", !package_mount_relative( "SRC\\..\\outside", FALSE, normalized ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"SRC\" Include=\"*.dat\" DestinationPath=\"\\..\\outside\"/></Chunk></Package>" );
    mount_fixture_license invalid;
    CHECK( "mount-invalid-layout-no-publication", package_mount_create( package, mount_fixture_right( invalid ), &mount ) == E_INVALIDARG && !mount && invalid.closes == 1 );
    content_join( root, L"Alias", path );
    CHECK( "mount-source-link-fixture", CreateSymbolicLinkW( path, ( std::wstring( root ) + L"\\SRC" ).c_str(),
        SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"Alias\" Include=\"*.dat\" DestinationPath=\"\\Data\"/></Chunk></Package>" );
    mount_fixture_license linked;
    CHECK( "mount-linked-source-rejected", FAILED( package_mount_create( package, mount_fixture_right( linked ), &mount ) ) &&
        !mount && linked.closes == 1 );
    CHECK( "mount-source-link-unlinked", RemoveDirectoryW( path ) );
    content_join( root, L"Extras\\alpha.dat", path ); write_text( path, "different asset" );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"SRC\" Include=\"alpha.dat\" DestinationPath=\"\\Data\"/>"
        "<FileGroup SourcePath=\"Extras\" Include=\"alpha.dat\" DestinationPath=\"\\data\"/></Chunk></Package>" );
    mount_fixture_license collision;
    CHECK( "mount-destination-case-collision-refused", package_mount_create( package, mount_fixture_right( collision ), &mount ) ==
        HRESULT_FROM_WIN32( ERROR_INVALID_DATA ) && !mount && collision.closes == 1 );
    CHECK( "mount-no-original-deletion-through-link", mount_fixture_bytes( std::wstring( root ) + L"\\SRC\\alpha.dat", "alpha content" ) );
    write_text( layout, mapping );
    CHECK( "mount-registry-drained", !package_mounts );
    CHECK( "mount-managed-workspace-cleared", SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", NULL ) );
    CHECK( "mount-managed-workspace-empty", RemoveDirectoryW( workspace ) );
    // Keep subsequent discovery independent of this additional synthetic package.
    DeleteFileW( layout );
}

/* FileGroup Exclude is a component pattern relative to the Include prefix.
 * Included files are projected; excluded files are never copied. Malformed or
 * escaping patterns reject the layout instead of silently including them. */
static void test_mount_exclude()
{
    configure( main_config );
    fixture( L"mount-exclude", "Nexus.Exclude", "D0000000000B", "Nexus.Base", "B00000000001", 0x51, FALSE );
    WCHAR root[MAX_PATH], src[MAX_PATH], content[MAX_PATH], layout[MAX_PATH], file[MAX_PATH], workspace[MAX_PATH];
    content_join( folder, L"mount-exclude", root );
    content_join( root, L"SRC", src );
    CHECK( "exclude-source-directory", CreateDirectoryW( src, NULL ) );
    content_join( src, L"alpha.dat", file ); write_text( file, "alpha" );
    content_join( src, L"beta.dat", file ); write_text( file, "beta" );
    content_join( src, L"Content", content );
    CHECK( "exclude-content-directory", CreateDirectoryW( content, NULL ) );
    content_join( content, L"keep.pak", file ); write_text( file, "keep" );
    content_join( content, L"skip_one.pak", file ); write_text( file, "skip" );
    content_join( root, L"layout_00000051-1111-2222-3333-444444444444.xml", layout );
    const char *excluded = "<Package><Chunk Id=\"1000\">"
        "<FileGroup SourcePath=\"SRC\" Include=\"*.dat\" Exclude=\"beta.dat\" DestinationPath=\"\\Data\"/>"
        "<FileGroup SourcePath=\"SRC\" Include=\"Content/*.pak\" Exclude=\"Content/skip_*.pak\" DestinationPath=\"\\Data\"/>"
        "</Chunk></Package>";
    write_text( layout, excluded );
    content_package package{};
    CHECK( "exclude-content-loaded", content_load( root, &package ) && package.content );
    package_mount_plan plan;
    CHECK( "exclude-plan-listed", package_mount_read_plan( package, plan ) == S_OK && plan.groups == 2 &&
        plan.files.size() == 2 );
    CHECK( "exclude-included-files", plan.destinations.count( L"Data\\alpha.dat" ) &&
        plan.destinations.count( L"Data\\keep.pak" ) );
    CHECK( "exclude-excluded-files", !plan.destinations.count( L"Data\\beta.dat" ) &&
        !plan.destinations.count( L"Data\\skip_one.pak" ) );
    content_join( folder, L"mount-exclude-workspace", workspace );
    CHECK( "exclude-workspace", CreateDirectoryW( workspace, NULL ) &&
        SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", workspace ) );
    mount_fixture_license license;
    XPackageMountHandle mount = NULL;
    CHECK( "exclude-mount-created", package_mount_create( package, mount_fixture_right( license ), &mount ) == S_OK && mount );
    if ( mount )
    {
        IXPackageImpl *api = GetPackageInterface();
        SIZE_T size = 0;
        char view_path[MAX_PATH * 4] = "";
        WCHAR view[MAX_PATH] = L"";
        BOOL path_ok = api->XPackageGetMountPathSize( mount, &size ) == S_OK && size > 1 &&
            api->XPackageGetMountPath( mount, size, view_path ) == S_OK &&
            MultiByteToWideChar( CP_UTF8, MB_ERR_INVALID_CHARS, view_path, -1, view, MAX_PATH ) > 0;
        CHECK( "exclude-mount-path", path_ok );
        CHECK( "exclude-mount-included", path_ok &&
            mount_fixture_bytes( std::wstring( view ) + L"\\Data\\alpha.dat", "alpha" ) &&
            mount_fixture_bytes( std::wstring( view ) + L"\\Data\\keep.pak", "keep" ) );
        CHECK( "exclude-mount-excluded-absent", path_ok &&
            GetFileAttributesW( ( std::wstring( view ) + L"\\Data\\beta.dat" ).c_str() ) == INVALID_FILE_ATTRIBUTES &&
            GetFileAttributesW( ( std::wstring( view ) + L"\\Data\\skip_one.pak" ).c_str() ) == INVALID_FILE_ATTRIBUTES );
        api->XPackageCloseMountHandle( mount );
    }
    CHECK( "exclude-workspace-cleared", SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", NULL ) );
    CHECK( "exclude-workspace-empty", RemoveDirectoryW( workspace ) );
    /* The optional attribute can be emitted with an empty value; that means
     * no exclusions, exactly like an absent attribute. */
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"SRC\" Include=\"*.dat\" Exclude=\"\" DestinationPath=\"\\Data\"/>"
        "<FileGroup SourcePath=\"SRC\" Include=\"Content/*.pak\" Exclude=\"\" DestinationPath=\"\\Data\"/></Chunk></Package>" );
    package_mount_plan empty_exclude;
    CHECK( "exclude-empty-accepted", package_mount_read_plan( package, empty_exclude ) == S_OK &&
        empty_exclude.files.size() == 4 );
    CHECK( "exclude-empty-keeps-all", empty_exclude.destinations.count( L"Data\\alpha.dat" ) &&
        empty_exclude.destinations.count( L"Data\\beta.dat" ) &&
        empty_exclude.destinations.count( L"Data\\keep.pak" ) &&
        empty_exclude.destinations.count( L"Data\\skip_one.pak" ) );
    for ( const char *normalized : { ".", "/" } )
    {
        char layout_text[256];
        snprintf( layout_text, sizeof( layout_text ),
            "<Package><Chunk><FileGroup SourcePath=\"SRC\" Include=\"*.dat\" Exclude=\"%s\" DestinationPath=\"\\Data\"/></Chunk></Package>",
            normalized );
        write_text( layout, layout_text );
        package_mount_plan normalized_plan;
        CHECK( "exclude-normalized-empty-accepted", package_mount_read_plan( package, normalized_plan ) == S_OK &&
            normalized_plan.files.size() == 2 );
        CHECK( "exclude-normalized-empty-keeps-all", normalized_plan.destinations.count( L"Data\\alpha.dat" ) &&
            normalized_plan.destinations.count( L"Data\\beta.dat" ) );
    }
    const char *bad[] = {
        "<Package><Chunk><FileGroup SourcePath=\"SRC\" Include=\"*.dat\" Exclude=\"../escape\" DestinationPath=\"\\Data\"/></Chunk></Package>",
        "<Package><Chunk><FileGroup SourcePath=\"SRC\" Include=\"*.dat\" Exclude=\"\\\\server\\share\" DestinationPath=\"\\Data\"/></Chunk></Package>",
        "<Package><Chunk><FileGroup SourcePath=\"SRC\" Include=\"*.dat\" Exclude=\"C:outside\" DestinationPath=\"\\Data\"/></Chunk></Package>",
    };
    for ( const char *bad_layout : bad )
    {
        write_text( layout, bad_layout );
        CHECK( "exclude-invalid-pattern-rejected", package_mount_read_plan( package, plan ) == E_INVALIDARG );
    }
    DeleteFileW( layout );
}

/* A tree extracted at its declared DestinationPath is what the launcher keeps
 * for content that is already deployed; the runtime must enumerate and mount it
 * without falling back to the build-machine SourcePath. */
static void test_deployed_destination()
{
    configure( main_config );
    WCHAR root[MAX_PATH], layout[MAX_PATH], file[MAX_PATH], nested[MAX_PATH], workspace[MAX_PATH], staging[MAX_PATH];
    content_package package{};
    package_mount_plan plan;
    char identifier[33];
    const char *deployed = "<Package><Chunk Id=\"1000\">"
        "<FileGroup SourcePath=\"build\" Include=\"MicrosoftGame.config\" DestinationPath=\"\\\"/>"
        "<FileGroup SourcePath=\"build\\Assets\" Include=\"*.png\" DestinationPath=\"\\Assets\"/>"
        "</Chunk></Package>";
    fixture( L"deployed", "Nexus.Deployed", "D0000000000A", "Nexus.Base", "B00000000001", 0x41, FALSE );
    content_join( folder, L"deployed", root );
    content_join( root, L"Assets", nested );
    CHECK( "deployed-payload-directory", CreateDirectoryW( nested, NULL ) );
    content_join( nested, L"logo.png", file );
    write_text( file, "deployed payload" );
    content_join( root, L"layout_00000041-1111-2222-3333-444444444444.xml", layout );
    write_text( layout, deployed );
    CHECK( "deployed-content-loaded", content_load( root, &package ) && package.content );
    CHECK( "deployed-content-identifier", !strcmp( package.identifier, "00000041111122223333444444444444" ) );
    CHECK( "deployed-content-query",
           content_query_identifier( "D0000000000A", sizeof( identifier ), identifier ) == S_OK &&
               !strcmp( identifier, "00000041111122223333444444444444" ) );
    CHECK( "deployed-mount-plan", package_mount_read_plan( package, plan ) == S_OK && plan.groups == 2 &&
                                      plan.files.size() == 2 && plan.destinations.count( L"Assets\\logo.png" ) );
    content_join( folder, L"deployed-workspace", workspace );
    CHECK( "deployed-mount-workspace",
           CreateDirectoryW( workspace, NULL ) && SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", workspace ) );
    mount_fixture_license license;
    XPackageMountHandle mount = NULL;
    CHECK( "deployed-mount-created",
           package_mount_create( package, mount_fixture_right( license ), &mount ) == S_OK && mount );
    if ( mount )
    {
        IXPackageImpl *api = GetPackageInterface();
        SIZE_T size = 0;
        char view_path[MAX_PATH * 4] = "";
        WCHAR view[MAX_PATH] = L"";
        BOOL path_ok = api->XPackageGetMountPathSize( mount, &size ) == S_OK && size > 1 &&
            api->XPackageGetMountPath( mount, size, view_path ) == S_OK &&
            MultiByteToWideChar( CP_UTF8, MB_ERR_INVALID_CHARS, view_path, -1, view, MAX_PATH ) > 0;
        CHECK( "deployed-mount-path", path_ok );
        CHECK( "deployed-mount-payload",
               path_ok && mount_fixture_bytes( std::wstring( view ) + L"\\Assets\\logo.png", "deployed payload" ) );
        api->XPackageCloseMountHandle( mount );
    }
    CHECK( "deployed-mount-workspace-cleared", SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", NULL ) );
    CHECK( "deployed-mount-workspace-empty", RemoveDirectoryW( workspace ) );
    content_join( nested, L"logo.png", file );
    CHECK( "deployed-payload-removed", DeleteFileW( file ) );
    CHECK( "deployed-missing-payload-rejected", !content_load( root, &package ) );
    write_text( file, "deployed payload" );
    /* A complete build tree must not override the deployed payload. */
    content_join( root, L"build", staging );
    CHECK( "deployed-staging-directory", CreateDirectoryW( staging, NULL ) );
    content_join( staging, L"MicrosoftGame.Config", file );
    write_text( file, "<Game/>" );
    content_join( staging, L"Assets", nested );
    CHECK( "deployed-staging-payload-directory", CreateDirectoryW( nested, NULL ) );
    content_join( nested, L"logo.png", file );
    write_text( file, "staging payload" );
    CHECK( "deployed-both-coordinates-destination-preferred", content_load( root, &package ) && package.content );
    package_mount_plan preferred;
    BOOL planned = package_mount_read_plan( package, preferred ) == S_OK && preferred.files.size() == 2;
    auto deployed_entry = preferred.destinations.find( L"Assets\\logo.png" );
    std::wstring deployed_source = std::wstring( root ) + L"\\Assets\\logo.png";
    CHECK( "deployed-both-coordinates-mount-plan",
           planned && deployed_entry != preferred.destinations.end() &&
               preferred.files[deployed_entry->second].source == deployed_source );
    /* Missing DestinationPath uses the declared SourcePath, never the root. */
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"Data\" Include=\"*.png\"/></Chunk></Package>" );
    content_join( root, L"Data", nested );
    CHECK( "deployed-no-destination-directory", CreateDirectoryW( nested, NULL ) );
    content_join( nested, L"logo.png", file );
    write_text( file, "source-only payload" );
    CHECK( "deployed-no-destination-source-valid", content_load( root, &package ) && package.content );
    package_mount_plan no_destination;
    CHECK( "deployed-no-destination-mount-plan", package_mount_read_plan( package, no_destination ) == S_OK &&
                                                    no_destination.files.size() == 1 &&
                                                    no_destination.destinations.count( L"Data\\logo.png" ) );
    CHECK( "deployed-no-destination-payload-removed", DeleteFileW( file ) );
    content_join( root, L"logo.png", file );
    write_text( file, "wrong root payload" );
    CHECK( "deployed-no-destination-root-payload-rejected", !content_load( root, &package ) );
    /* An invalid declared path must not hide behind the other coordinate. */
    write_text( layout, "<Package><Chunk>"
        "<FileGroup SourcePath=\"build\\..\\outside\" Include=\"*.png\" DestinationPath=\"\\Assets\"/>"
        "</Chunk></Package>" );
    CHECK( "deployed-invalid-source-declaration-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk>"
        "<FileGroup SourcePath=\"build\\Assets\" Include=\"*.png\" DestinationPath=\"C:\\outside\"/>"
        "</Chunk></Package>" );
    CHECK( "deployed-invalid-destination-declaration-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk>"
        "<FileGroup SourcePath=\"build\\Assets\" Include=\"*.png\" DestinationPath=\"\\\\server\\share\"/>"
        "</Chunk></Package>" );
    CHECK( "deployed-invalid-unc-declaration-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk>"
        "<FileGroup SourcePath=\".. \" Include=\"*.png\" DestinationPath=\"\\Assets\"/>"
        "</Chunk></Package>" );
    CHECK( "deployed-invalid-source-dotspace-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk>"
        "<FileGroup SourcePath=\"build\\Assets\" Include=\"*.png\" DestinationPath=\"\\.. \"/>"
        "</Chunk></Package>" );
    CHECK( "deployed-invalid-destination-dotspace-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk>"
        "<FileGroup SourcePath=\"build\\Assets\" Include=\"*.png\" DestinationPath=\"\\Assets.\"/>"
        "</Chunk></Package>" );
    CHECK( "deployed-invalid-destination-trailing-dot-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"Assets\" Include=\"Data.\\*.png\"/></Chunk></Package>" );
    CHECK( "deployed-invalid-include-prefix-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"Assets\" Include=\"As*ets\\*.png\"/></Chunk></Package>" );
    CHECK( "deployed-invalid-include-wildcard-prefix-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"Assets\" Include=\"Data|\\*.png\"/></Chunk></Package>" );
    CHECK( "deployed-invalid-include-character-rejected", !content_load( root, &package ) );
    {
        char prefix[MAX_PATH];
        const char *leaf;
        CHECK( "deployed-include-prefix-valid",
               content_include_parts( "Data\\*.png", prefix, sizeof( prefix ), &leaf ) &&
                   !strcmp( prefix, "Data" ) && !strcmp( leaf, "*.png" ) );
        CHECK( "deployed-include-prefix-dot-rejected",
               !content_include_parts( "Data.\\*.png", prefix, sizeof( prefix ), &leaf ) );
        CHECK( "deployed-include-prefix-space-rejected",
               !content_include_parts( "Data \\*.png", prefix, sizeof( prefix ), &leaf ) );
        CHECK( "deployed-include-prefix-wildcard-rejected",
               !content_include_parts( "As*ets\\*.png", prefix, sizeof( prefix ), &leaf ) );
        CHECK( "deployed-include-prefix-character-rejected",
               !content_include_parts( "Data|\\*.png", prefix, sizeof( prefix ), &leaf ) );
    }
    {
        char relative[MAX_PATH];
        CHECK( "deployed-location-dotspace-rejected", !content_package_relative( ".. ", relative, sizeof( relative ) ) );
        CHECK( "deployed-location-trailing-dot-rejected", !content_package_relative( "Assets.", relative, sizeof( relative ) ) );
        CHECK( "deployed-location-normalized",
               content_package_relative( "./Assets/", relative, sizeof( relative ) ) && !strcmp( relative, "Assets" ) );
    }
    /* Groups that only resolve under different coordinates reject the package. */
    write_text( layout, "<Package><Chunk>"
        "<FileGroup SourcePath=\".\" Include=\"MicrosoftGame.config\" DestinationPath=\"\\\"/>"
        "<FileGroup SourcePath=\"OnlySource\" Include=\"*.png\" DestinationPath=\"\\MissingDest\"/>"
        "<FileGroup SourcePath=\"build\\Extra\" Include=\"*.dat\" DestinationPath=\"\\Data\"/>"
        "</Chunk></Package>" );
    content_join( root, L"OnlySource", nested );
    CHECK( "deployed-mixed-source-directory", CreateDirectoryW( nested, NULL ) );
    content_join( nested, L"a.png", file );
    write_text( file, "source only" );
    content_join( root, L"Data", nested );
    content_join( nested, L"b.dat", file );
    write_text( file, "destination only" );
    CHECK( "deployed-mixed-coordinates-rejected", !content_load( root, &package ) );
    /* A layout cannot reach the payload through a reparse-point directory. */
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"Alias\" Include=\"*.png\"/></Chunk></Package>" );
    content_join( root, L"Real", nested );
    CHECK( "deployed-reparse-target", CreateDirectoryW( nested, NULL ) );
    content_join( nested, L"logo.png", file );
    write_text( file, "linked payload" );
    content_join( root, L"Alias", staging );
    CHECK( "deployed-reparse-link", CreateSymbolicLinkW( staging, nested,
        SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE ) );
    CHECK( "deployed-reparse-directory-rejected", !content_load( root, &package ) );
    CHECK( "deployed-reparse-link-removed", RemoveDirectoryW( staging ) );
    DeleteFileW( layout );
}

/* Report 584: an extracted addon layout may retain an absolute build-machine
 * SourcePath. That coordinate is opaque installation metadata and must never be
 * opened, joined to the extracted root or used as a fallback. A complete tree
 * deployed at an explicit DestinationPath must still be discovered, enumerated,
 * chunk-resolved and mounted. All identifiers and payloads below are synthetic;
 * no game bits, no account and no signed license are involved. */
static void test_deployed_host_source()
{
    configure( main_config );
    WCHAR root[MAX_PATH], layout[MAX_PATH], file[MAX_PATH], content[MAX_PATH], data[MAX_PATH], workspace[MAX_PATH],
        linked[MAX_PATH];
    content_package package{};
    package_mount_plan plan;
    char identifier[33], mapping[4096];
    const char *drive_forward = "D:/titles/RE237/project_Hideki_MSG/package/source_IV";
    const char *drive_backslash = "D:\\titles\\RE237\\project_Hideki_MSG\\package\\source_IV";
    const char *unc_source = "\\\\buildhost\\share\\RE237\\project\\source_IV";
    fixture( L"host-source", "Nexus.Host", "D0000000000C", "Nexus.Base", "B00000000001", 0x61, FALSE );
    content_join( folder, L"host-source", root );
    content_join( root, L"Content", content );
    CHECK( "host-source-content-directory", CreateDirectoryW( content, NULL ) );
    content_join( content, L"re_dlc_000.pak", file );
    write_text( file, "synthetic re2 dlc pak, not game bits" );
    content_join( root, L"Data", data );
    CHECK( "host-source-data-directory", CreateDirectoryW( data, NULL ) );
    content_join( data, L"extra.dat", file );
    write_text( file, "synthetic unc destination payload" );
    content_join( root, L"note.txt", file );
    write_text( file, "synthetic slash-root payload" );
    content_join( root, L"layout_00000061-1111-2222-3333-444444444444.xml", layout );
    snprintf( mapping, sizeof( mapping ),
              "<Package><Chunk Id=\"1000\">"
              "<FileGroup SourcePath=\"%s\" Include=\"MicrosoftGame.config\" DestinationPath=\"\\\"/>"
              "<FileGroup SourcePath=\"%s\" Include=\"*.pak\" DestinationPath=\"\\Content\"/>"
              "<FileGroup SourcePath=\"%s\" Include=\"*.dat\" DestinationPath=\"/Data\"/>"
              "<FileGroup SourcePath=\"%s\" Include=\"note.txt\" DestinationPath=\"/\"/>"
              "</Chunk></Package>",
              drive_forward, drive_backslash, unc_source, drive_forward );
    write_text( layout, mapping );
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", root );
    BOOL loaded = content_load( root, &package ) && package.content;
    CHECK( "host-source-content-loaded", loaded );
    CHECK( "host-source-content-identifier",
           loaded && !strcmp( package.identifier, "00000061111122223333444444444444" ) );
    CHECK( "host-source-content-query",
           content_query_identifier( "D0000000000C", sizeof( identifier ), identifier ) == S_OK &&
               !strcmp( identifier, "00000061111122223333444444444444" ) );
    CHECK( "host-source-reverse-query",
           xpackage_query_content_store( "00000061111122223333444444444444", sizeof( identifier ), identifier ) ==
                   S_OK &&
               !strcmp( identifier, "D0000000000C" ) );
    enumerate( XPackageEnumerationScope::ThisOnly, 1, FALSE );
    IXPackageImpl *api = GetPackageInterface();
    IXPackageImpl2 *api2 = static_cast<IXPackageImpl2 *>( api );
    IXPackageImpl3 *api3 = static_cast<IXPackageImpl3 *>( api );
#define HOST_ENUMERATE( name, call )                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        expected = 1;                                                                                                  \
        visits = 0;                                                                                                    \
        stop_early = FALSE;                                                                                            \
        CHECK( name, ( call ) == S_OK && visits == 1 );                                                                \
    } while ( 0 )
    HOST_ENUMERATE( "host-source-enumerate-legacy",
                    api->XPackageEnumeratePackagesLegacy( XPackageKind::Content,
                                                          XPackageEnumerationScope::ThisOnly, NULL, visit ) );
    HOST_ENUMERATE( "host-source-enumerate-current",
                    api->XPackageEnumeratePackages( XPackageKind::Content, XPackageEnumerationScope::ThisOnly, NULL,
                                                    visit ) );
    HOST_ENUMERATE( "host-source-enumerate-2",
                    api2->XPackageEnumeratePackages2( XPackageKind::Content, XPackageEnumerationScope::ThisOnly, NULL,
                                                      visit ) );
    HOST_ENUMERATE( "host-source-enumerate-3",
                    api3->XPackageEnumeratePackages3( XPackageKind::Content, XPackageEnumerationScope::ThisOnly, NULL,
                                                      visit ) );
#undef HOST_ENUMERATE
    CHECK( "host-source-chunk-resolve",
           api->XPackageChangeChunkInstallOrder( "00000061111122223333444444444444", 0, NULL ) == S_OK );
    BOOL planned = package_mount_read_plan( package, plan ) == S_OK && plan.groups == 4 && plan.files.size() == 4;
    CHECK( "host-source-mount-plan", planned && plan.destinations.count( L"Content\\re_dlc_000.pak" ) &&
                                         plan.destinations.count( L"Data\\extra.dat" ) &&
                                         plan.destinations.count( L"MicrosoftGame.config" ) &&
                                         plan.destinations.count( L"note.txt" ) );
    std::wstring pak_source = std::wstring( root ) + L"\\Content\\re_dlc_000.pak";
    auto pak_entry = plan.destinations.find( L"Content\\re_dlc_000.pak" );
    BOOL package_sources = planned && pak_entry != plan.destinations.end() &&
                           plan.files[pak_entry->second].source == pak_source;
    for ( const auto &planned_file : plan.files )
        if ( planned_file.source.rfind( std::wstring( root ) + L"\\", 0 ) != 0 ||
             planned_file.source.find( L"titles" ) != std::wstring::npos ||
             planned_file.source.find( L"buildhost" ) != std::wstring::npos )
            package_sources = FALSE;
    CHECK( "host-source-mount-sources-package-root", package_sources );
    content_join( folder, L"host-source-workspace", workspace );
    CHECK( "host-source-workspace",
           CreateDirectoryW( workspace, NULL ) && SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", workspace ) );
    mount_fixture_license license;
    XPackageMountHandle mount = NULL;
    CHECK( "host-source-mount-created",
           loaded && package_mount_create( package, mount_fixture_right( license ), &mount ) == S_OK && mount );
    if ( mount )
    {
        SIZE_T size = 0;
        char view_path[MAX_PATH * 4] = "";
        WCHAR view[MAX_PATH] = L"";
        BOOL path_ok = api->XPackageGetMountPathSize( mount, &size ) == S_OK && size > 1 &&
                       api->XPackageGetMountPath( mount, size, view_path ) == S_OK &&
                       MultiByteToWideChar( CP_UTF8, MB_ERR_INVALID_CHARS, view_path, -1, view, MAX_PATH ) > 0;
        CHECK( "host-source-mount-path", path_ok );
        CHECK( "host-source-mount-payload",
               path_ok && mount_fixture_bytes( std::wstring( view ) + L"\\Content\\re_dlc_000.pak",
                                               "synthetic re2 dlc pak, not game bits" ) );
        api->XPackageCloseMountHandle( mount );
    }
    CHECK( "host-source-workspace-cleared", SetEnvironmentVariableW( L"XODUS_MOUNT_ROOT", NULL ) );
    CHECK( "host-source-workspace-empty", RemoveDirectoryW( workspace ) );
    /* A host source with no usable destination cannot guess the package root. */
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/RE237/source\" Include=\"*.pak\"/>"
                        "</Chunk></Package>" );
    CHECK( "host-source-no-destination-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/RE237/source\" Include=\"*.pak\""
                        " DestinationPath=\"\"/></Chunk></Package>" );
    CHECK( "host-source-empty-destination-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:relative/build\" Include=\"*.pak\""
                        " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "host-source-drive-relative-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/&#1;build/source\" Include=\"*.pak\""
                        " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "host-source-control-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/*/source\" Include=\"*.pak\""
                        " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "host-source-wildcard-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"..\\outside\" Include=\"*.pak\""
                        " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "parent-build-source-explicit-destination-loaded", content_load( root, &package ) );
    /* #657: build-layout parent prefixes are never used as file coordinates. */
    write_text( layout, "<Package><Chunk Id=\"1000\">"
                         "<FileGroup SourcePath=\"../../build/root\" Include=\"MicrosoftGame.config\" DestinationPath=\".\"/>"
                         "<FileGroup SourcePath=\"..\\../Stalker2\\Plugins\\gamefeatures\\S2_DLC1\\Content\\Paks\\WinGDK\""
                         " Include=\"*.pak\" DestinationPath=\"\\Content\"/>"
                         "</Chunk></Package>" );
    CHECK( "parent-build-source-discovered", content_load( root, &package ) );
    CHECK( "parent-build-source-enumerated", content_query_identifier( "D0000000000C", sizeof( identifier ), identifier ) == S_OK );
    package_mount_plan parent_plan;
    CHECK( "parent-build-source-projected", package_mount_read_plan( package, parent_plan ) == S_OK &&
               parent_plan.groups == 2 && parent_plan.files.size() == 2 &&
               parent_plan.destinations.count( L"Content\\re_dlc_000.pak" ) &&
               parent_plan.files[parent_plan.destinations.at( L"Content\\re_dlc_000.pak" )].source == pak_source );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"..\\outside\" Include=\"*.pak\"/></Chunk></Package>" );
    CHECK( "parent-build-source-without-destination-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"..\\outside\" Include=\"*.pak\""
                         " DestinationPath=\"\"/></Chunk></Package>" );
    CHECK( "parent-build-source-empty-destination-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"build\\..\\outside\" Include=\"*.pak\""
                         " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "host-source-traversal-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\".././\" Include=\"*.pak\""
                         " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "parent-build-source-empty-suffix-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"../build/*\" Include=\"*.pak\""
                         " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "parent-build-source-wildcard-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/source\" Include=\"*.pak\""
                        " DestinationPath=\"C:\\outside\"/></Chunk></Package>" );
    CHECK( "host-source-drive-destination-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/source\" Include=\"*.pak\""
                        " DestinationPath=\"\\\\server\\share\"/></Chunk></Package>" );
    CHECK( "host-source-unc-destination-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/source\" Include=\"*.pak\""
                        " DestinationPath=\"\\..\\outside\"/></Chunk></Package>" );
    CHECK( "host-source-traversal-destination-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/source\" Include=\"..\\*.pak\""
                        " DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "host-source-invalid-include-rejected", !content_load( root, &package ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/source\" Include=\"*.pak\""
                        " Exclude=\"../escape\" DestinationPath=\"\\Content\"/></Chunk></Package>" );
    CHECK( "host-source-invalid-exclude-rejected", content_load( root, &package ) &&
                                                      package_mount_read_plan( package, plan ) == E_INVALIDARG );
    content_join( root, L"Linked", linked );
    CHECK( "host-source-reparse-link",
           CreateSymbolicLinkW( linked, content,
                                SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE ) );
    write_text( layout, "<Package><Chunk><FileGroup SourcePath=\"D:/titles/source\" Include=\"*.pak\""
                        " DestinationPath=\"\\Linked\"/></Chunk></Package>" );
    CHECK( "host-source-reparse-destination-rejected", !content_load( root, &package ) );
    CHECK( "host-source-reparse-link-removed", RemoveDirectoryW( linked ) );
    write_text( layout, mapping );
    content_join( content, L"re_dlc_000.pak", file );
    CHECK( "host-source-payload-removed", DeleteFileW( file ) );
    CHECK( "host-source-missing-payload-rejected", !content_load( root, &package ) );
    write_text( file, "synthetic re2 dlc pak, not game bits" );
    write_text( layout, "<Package><Chunk>"
                        "<FileGroup SourcePath=\"D:/titles/source\" Include=\"MicrosoftGame.config\""
                        " DestinationPath=\"\\\"/>"
                        "<FileGroup SourcePath=\"D:/titles/source\" Include=\"*.pak\" DestinationPath=\"\\Content\"/>"
                        "<FileGroup SourcePath=\"D:/titles/source\" Include=\"*.bin\" DestinationPath=\"\\Missing\"/>"
                        "</Chunk></Package>" );
    CHECK( "host-source-one-group-missing-rejected", !content_load( root, &package ) );
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", folder );
}

/* FH5 layout size: a package layout is a large, still fixed, XML input. The
 * reader's default bound stays CONTENT_XML_LIMIT; only the layout readers name
 * CONTENT_LAYOUT_XML_LIMIT. The chunk reader's separate FileGroup bound must
 * cover a real title layout (21,488 groups) without lifting the chunk, file,
 * per-group entry or path limits. Every layout here is synthetic: no game bits
 * are copied, and nothing is licensed, mounted or installed. */
static BOOL layout_write( const WCHAR *path, const char *text, SIZE_T length )
{
    HANDLE file = CreateFileW( path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL );
    DWORD written;
    BOOL ok = file != INVALID_HANDLE_VALUE && length <= MAXDWORD &&
              WriteFile( file, text, ( DWORD )length, &written, NULL ) && written == length;
    if ( file != INVALID_HANDLE_VALUE ) CloseHandle( file );
    CHECK( "layout-write", ok );
    return ok;
}

/* Real FH5 layout: 3,577,674 bytes, 1,959 chunks, 21,488 FileGroups. These
 * synthetic groups are larger than FH5's, so the filler is calibrated to keep
 * the fixture near the real size instead of inventing a smaller one. */
#define LAYOUT_REAL_BYTES 3577674
#define LAYOUT_REAL_CHUNKS 1958 /* Numeric chunks plus registration give 1,959. */
#define LAYOUT_REAL_GROUPS 21488

/* Deterministic filler: one or more XML comments totalling exactly `bytes`.
 * libxml2 rejects a single text node longer than XML_MAX_TEXT_LENGTH, so the
 * filler is split instead of relying on an oversized comment. */
#define LAYOUT_FILLER_NODE ( 4 * 1024 * 1024 )
static SIZE_T layout_filler( char *out, SIZE_T bytes )
{
    SIZE_T used = 0;
    while ( bytes >= 8 )
    {
        SIZE_T part = bytes < LAYOUT_FILLER_NODE ? bytes : LAYOUT_FILLER_NODE;
        SIZE_T i;
        memcpy( out + used, "<!--", 4 );
        for ( i = 4; i + 3 < part; ++i ) out[used + i] = 'x';
        memcpy( out + used + part - 3, "-->", 3 );
        used += part;
        bytes -= part;
    }
    return used;
}

/* Real-shape layout: registration plus `chunks` chunks, `groups` FileGroups in
 * total, `filler` comment bytes, and an optional tail inserted just before the
 * root close so a rejection is attributable to the tail, not a truncation. */
static SIZE_T layout_build( char *text, SIZE_T size, UINT chunks, UINT groups, SIZE_T filler, const char *tail )
{
    SIZE_T used = 0;
    UINT chunk, index = 0;
    int count;
    /* The registration chunk holds one group; the rest are spread over
     * `chunks` chunks, so at least one group must remain for them. */
    if ( size < 256 || !chunks || groups < 2 || chunks > groups - 1 ) return 0;
    count = snprintf( text, size, "<?xml version=\"1.0\" encoding=\"us-ascii\"?>\n<Package>\n"
                                  "  <Chunk Id=\"Registration\" Tags=\"OffDisc\">\n"
                                  "    <FileGroup DestinationPath=\"\\\" SourcePath=\".\\\" Include=\"MicrosoftGame.Config\" />\n"
                                  "  </Chunk>\n" );
    if ( count < 0 || ( SIZE_T )count >= size ) return 0;
    used = count;
    for ( chunk = 1; chunk <= chunks; ++chunk )
    {
        UINT in_chunk = 1 + ( groups - 1 - chunks ) / chunks + ( chunk <= ( groups - 1 - chunks ) % chunks ? 1 : 0 );
        count = snprintf( text + used, size - used, "  <Chunk Id=\"%u\" Tags=\"OffDisc\">\n", chunk );
        if ( count < 0 || ( SIZE_T )count >= size - used ) return 0;
        used += count;
        while ( in_chunk )
        {
            --in_chunk;
            count = snprintf( text + used, size - used,
                              "    <FileGroup DestinationPath=\"\\media\\assets\" SourcePath=\".\\media\\assets\""
                              " Include=\"synthetic_%u.dat\" />\n",
                              index++ );
            if ( count < 0 || ( SIZE_T )count >= size - used ) return 0;
            used += count;
        }
        count = snprintf( text + used, size - used, "  </Chunk>\n" );
        if ( count < 0 || ( SIZE_T )count >= size - used ) return 0;
        used += count;
    }
    if ( filler && used + filler + 32 >= size ) return 0;
    used += layout_filler( text + used, filler );
    if ( tail )
    {
        SIZE_T length = strlen( tail );
        if ( used + length + 32 >= size ) return 0;
        memcpy( text + used, tail, length );
        used += length;
    }
    count = snprintf( text + used, size - used, "</Package>" );
    if ( count < 0 || ( SIZE_T )count >= size - used ) return 0;
    return used + count;
}

/* Enumerate one synthetic package through the real discovery path. The fixture
 * is created separately so a caller can replace its layout first. */
static unsigned layout_enumerate( const WCHAR *name )
{
    WCHAR root[MAX_PATH];
    content_join( folder, name, root );
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", root );
    expected = 1;
    visits = 0;
    stop_early = FALSE;
    HRESULT hr = enumerate_content_packages( XPackageEnumerationScope::ThisOnly, NULL, visit );
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", folder );
    return hr == S_OK ? visits : 0xffffffffu;
}

/* The top-level Chunk element holding the most FileGroups; the registration
 * chunk is not the one that exercises the group bound. */
static xmlNodePtr layout_largest_chunk( xmlDocPtr doc )
{
    xmlNodePtr root = doc ? xmlDocGetRootElement( doc ) : NULL, best = NULL;
    UINT most = 0;
    for ( xmlNodePtr node = root ? root->children : NULL; node; node = node->next )
    {
        UINT count = 0;
        if ( node->type != XML_ELEMENT_NODE || strcmp( ( char * )node->name, "Chunk" ) ) continue;
        for ( xmlNodePtr group = node->children; group; group = group->next )
            if ( group->type == XML_ELEMENT_NODE && !strcmp( ( char * )group->name, "FileGroup" ) ) count++;
        if ( count > most )
        {
            most = count;
            best = node;
        }
    }
    return best;
}

static void test_layout_size()
{
    WCHAR root[MAX_PATH], layout[MAX_PATH], file[MAX_PATH];
    content_package package{};
    char *text = static_cast<char *>( malloc( 12 * 1024 * 1024 ) );
    char identifier[33];
    CHECK( "layout-buffer", text != NULL );
    if ( !text ) return;
    configure( main_config );
    CHECK( "layout-bounds-ordered", CONTENT_XML_LIMIT == 1024 * 1024 && CONTENT_LAYOUT_XML_LIMIT == 8 * 1024 * 1024 &&
                                        CHUNKS_FILE_GROUPS_MAX == 65536 && CHUNKS_MAX == 4096 &&
                                        CHUNKS_FILES_MAX == 65536 );
    /* The real FH5 layout is 3,577,674 bytes: above the default bound and
     * below the named layout bound. */
    fixture( L"layout-size", "Nexus.Layout", "D0000000000D", "Nexus.Base", "B00000000001", 0x71, FALSE );
    content_join( folder, L"layout-size", root );
    content_join( root, L"layout_00000071-1111-2222-3333-444444444444.xml", layout );
    SIZE_T bare = layout_build( text, 12 * 1024 * 1024, LAYOUT_REAL_CHUNKS, LAYOUT_REAL_GROUPS, 0, NULL );
    SIZE_T length = layout_build( text, 12 * 1024 * 1024, LAYOUT_REAL_CHUNKS, LAYOUT_REAL_GROUPS,
                                  bare < LAYOUT_REAL_BYTES ? LAYOUT_REAL_BYTES - bare : 0, NULL );
    CHECK( "layout-real-shape-size", length > CONTENT_XML_LIMIT && length < CONTENT_LAYOUT_XML_LIMIT );
    CHECK( "layout-real-shape-written", layout_write( layout, text, length ) );
    CHECK( "layout-default-bound-unchanged", !content_read_xml( layout ) );
    /* The default rejection is a real bound, not a parse artifact: the same
     * bytes parse once the caller names the layout bound. */
    {
        xmlDocPtr named = content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT );
        CHECK( "layout-named-bound-reads", named != NULL );
        CHECK( "layout-real-shape-chunk-count", named && xmlChildElementCount( xmlDocGetRootElement( named ) ) == 1959 );
        if ( named ) xmlFreeDoc( named );
    }
    /* The package reader keeps its own, unchanged 256-group declaration bound;
     * the larger read bound does not lift it. */
    {
        xmlDocPtr doc = content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT );
        UINT declared = 0;
        CHECK( "layout-real-shape-package-bound",
               doc && !content_layout_declarations( xmlDocGetRootElement( doc )->children, 0, &declared ) &&
                   declared == 257 && !content_load( root, &package ) );
        if ( doc ) xmlFreeDoc( doc );
    }
    /* Above the named bound the layout is rejected as invalid data, exactly as
     * any unreadable layout is, and the default bound still rejects it. */
    length = layout_build( text, 12 * 1024 * 1024, LAYOUT_REAL_CHUNKS, LAYOUT_REAL_GROUPS, CONTENT_LAYOUT_XML_LIMIT + 1, NULL );
    CHECK( "layout-above-named-bound-size", length > CONTENT_LAYOUT_XML_LIMIT );
    CHECK( "layout-above-named-bound-written", layout_write( layout, text, length ) );
    CHECK( "layout-above-named-bound-rejected", !content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT ) &&
                                                    !content_load( root, &package ) );
    CHECK( "layout-above-named-bound-no-query",
           content_query_identifier( "D0000000000D", sizeof( identifier ), identifier ) == E_INVALIDARG &&
               !identifier[0] );
    /* The chunk reader names the same layout bound; it is not a package
     * admission bypass, so an identifier that is not installed still fails. */
    {
        struct chunk_snapshot *snapshot = NULL;
        CHECK( "layout-chunk-unknown-id",
               chunks_load( "00000071111122223333444444444444", FALSE, &snapshot ) ==
                       E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER &&
                   !snapshot );
        CHECK( "layout-chunk-unknown-id-query",
               GetPackageInterface()->XPackageChangeChunkInstallOrder( "00000071111122223333444444444444", 0, NULL ) ==
                   E_GAMEPACKAGE_NO_PACKAGE_IDENTIFIER );
    }
    /* A valid prolog DTD on otherwise-valid large XML reaches the explicit
     * subset guard, rather than merely testing malformed XML syntax. */
    {
        length = layout_build( text, 12 * 1024 * 1024, LAYOUT_REAL_CHUNKS, LAYOUT_REAL_GROUPS, 0, NULL );
        const char *dtd = "<!DOCTYPE Package [<!ENTITY synthetic 'payload'>]>\n";
        char *start = strstr( text, "<Package>" );
        SIZE_T dtd_length = strlen( dtd );
        CHECK( "layout-dtd-prolog-location", start != NULL );
        if ( start )
        {
            memmove( start + dtd_length, start, length - ( SIZE_T )( start - text ) + 1 );
            memcpy( start, dtd, dtd_length );
            length += dtd_length;
            xmlDocPtr control = xmlReadMemory( text, ( int )length, NULL, NULL,
                                               XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING );
            CHECK( "layout-dtd-otherwise-valid", control && control->intSubset && length > CONTENT_XML_LIMIT );
            if ( control ) xmlFreeDoc( control );
            CHECK( "layout-dtd-written", layout_write( layout, text, length ) );
            CHECK( "layout-dtd-large-rejected", !content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT ) );
        }
    }
    /* A malformed or truncating tail past the old 1 MiB bound is rejected
     * instead of being read as valid. */
    const char *tails[] = {
        "<Chunk Id=\"1\">\n    <FileGroup DestinationPath=\"\\\" SourcePath=\".\\\" Include=\"synthetic.dat\" />",
    };
    for ( const char *tail : tails )
    {
        length = layout_build( text, 12 * 1024 * 1024, LAYOUT_REAL_CHUNKS, LAYOUT_REAL_GROUPS, CONTENT_XML_LIMIT, tail );
        CHECK( "layout-tail-size", length > CONTENT_XML_LIMIT && length < CONTENT_LAYOUT_XML_LIMIT );
        CHECK( "layout-tail-written", layout_write( layout, text, length ) );
        CHECK( "layout-tail-rejected", !content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT ) );
    }
    /* FileGroup bound: 16,385 (the first total the old chunk bound rejected)
     * and the real 21,488 are admitted; above the named bound is not. One chunk
     * carries every group, so the bound itself decides. The registration chunk
     * already holds one group, so the chunk under test holds `total - 1`. */
    {
        struct chunk_snapshot *snapshot = NULL;
        UINT counts[] = { 16385, 21488, CHUNKS_FILE_GROUPS_MAX + 1 };
        for ( UINT in_chunk : counts )
        {
            const UINT total = in_chunk + 1;
            length = layout_build( text, 12 * 1024 * 1024, 1, total, 0, NULL );
            CHECK( "layout-groups-size", length && length < CONTENT_LAYOUT_XML_LIMIT );
            CHECK( "layout-groups-written", layout_write( layout, text, length ) );
            /* The package reader keeps its own, unchanged declaration bound. */
            UINT declared = 0;
            xmlDocPtr declared_doc = content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT );
            CHECK( "layout-groups-package-bound",
                   !content_load( root, &package ) && declared_doc &&
                       !content_layout_declarations( xmlDocGetRootElement( declared_doc )->children, 0, &declared ) &&
                       declared == 257 );
            if ( declared_doc ) xmlFreeDoc( declared_doc );
            /* The chunk reader's group bound is reached only after reading. */
            xmlDocPtr doc = content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT );
            xmlNodePtr chunk = layout_largest_chunk( doc );
            snapshot = static_cast<struct chunk_snapshot *>( calloc( 1, sizeof( *snapshot ) ) );
            XPackageChunkAvailability availability;
            HRESULT hr = !doc || !chunk || !snapshot
                             ? E_OUTOFMEMORY
                             : chunks_files( root, chunk, snapshot, 0, &availability, FALSE, FALSE );
            CHECK( "layout-groups-chunk-bound",
                   in_chunk > CHUNKS_FILE_GROUPS_MAX ? hr == HRESULT_FROM_WIN32( ERROR_INVALID_DATA ) : hr == S_OK );
            /* The counter is incremented before the bound is compared, so a
             * rejected chunk records exactly one group past the bound. */
            CHECK( "layout-groups-chunk-count",
                   snapshot && snapshot->groups == ( in_chunk > CHUNKS_FILE_GROUPS_MAX ? CHUNKS_FILE_GROUPS_MAX + 1
                                                                                     : in_chunk ) );
            chunks_free( snapshot );
            if ( doc ) xmlFreeDoc( doc );
        }
        /* A traversal after the old 1 MiB bound is still rejected by the chunk
         * reader, so the larger read does not relax path validation. The only
         * chunk after registration carries the escape declaration. */
        {
            SIZE_T used = 0;
            int count = snprintf( text, 12 * 1024 * 1024,
                                  "<?xml version=\"1.0\" encoding=\"us-ascii\"?>\n<Package>\n"
                                  "  <Chunk Id=\"Registration\" Tags=\"OffDisc\">\n"
                                  "    <FileGroup DestinationPath=\"\\\" SourcePath=\".\\\""
                                  " Include=\"MicrosoftGame.Config\" />\n"
                                  "  </Chunk>\n  <Chunk Id=\"1\" Tags=\"OffDisc\">\n"
                                  "    <FileGroup DestinationPath=\"\\media\\assets\" SourcePath=\".\\media\\assets\""
                                  " Include=\"synthetic.dat\" />\n" );
            CHECK( "layout-groups-traversal-head", count > 0 );
            used = ( SIZE_T )count;
            used += layout_filler( text + used, CONTENT_XML_LIMIT + 4096 );
            CHECK( "layout-groups-traversal-offset", used > CONTENT_XML_LIMIT );
            count = snprintf( text + used, 12 * 1024 * 1024 - used,
                              "    <FileGroup DestinationPath=\"\\..\\escape\" SourcePath=\".\\\""
                              " Include=\"synthetic.dat\" />\n  </Chunk>\n</Package>" );
            length = count > 0 ? used + ( SIZE_T )count : 0;
        }
        CHECK( "layout-groups-traversal-size", length > CONTENT_XML_LIMIT && length < CONTENT_LAYOUT_XML_LIMIT );
        CHECK( "layout-groups-traversal-written", layout_write( layout, text, length ) );
        xmlDocPtr doc = content_read_xml( layout, CONTENT_LAYOUT_XML_LIMIT );
        xmlNodePtr chunk = layout_largest_chunk( doc );
        snapshot = static_cast<struct chunk_snapshot *>( calloc( 1, sizeof( *snapshot ) ) );
        XPackageChunkAvailability availability;
        CHECK( "layout-groups-traversal-rejected",
               doc && chunk && snapshot &&
                   chunks_files( root, chunk, snapshot, 0, &availability, FALSE, FALSE ) ==
                       HRESULT_FROM_WIN32( ERROR_INVALID_DATA ) );
        chunks_free( snapshot );
        if ( doc ) xmlFreeDoc( doc );
        /* The same declaration is rejected by the package reader, which keeps
         * its own path and declaration rules. */
        CHECK( "layout-groups-traversal-package-rejected", !content_load( root, &package ) );
    }
    /* Discovery end to end: neither a real-shape nor an oversized layout is
     * admitted as installed content, because the package reader's own
     * declaration bound is unchanged and the read bound alone admits nothing. */
    fixture( L"layout-enumerate", "Nexus.Layout", "D0000000000E", "Nexus.Base", "B00000000001", 0x72, FALSE );
    content_join( folder, L"layout-enumerate", root );
    content_join( root, L"layout_00000072-1111-2222-3333-444444444444.xml", layout );
    length = layout_build( text, 12 * 1024 * 1024, LAYOUT_REAL_CHUNKS, LAYOUT_REAL_GROUPS, 0, NULL );
    CHECK( "layout-enumerate-real-shape-written", layout_write( layout, text, length ) );
    /* Above the package reader's unchanged 256-declaration bound, so it is not
     * enumerated as installed content; the larger read bound alone does not
     * admit it. */
    CHECK( "layout-enumerate-real-shape-rejected", layout_enumerate( L"layout-enumerate" ) == 0 );
    length = layout_build( text, 12 * 1024 * 1024, LAYOUT_REAL_CHUNKS, LAYOUT_REAL_GROUPS, CONTENT_LAYOUT_XML_LIMIT + 1, NULL );
    CHECK( "layout-enumerate-oversized-written", layout_write( layout, text, length ) );
    CHECK( "layout-enumerate-oversized-rejected", layout_enumerate( L"layout-enumerate" ) == 0 );
    /* The package metadata inputs keep the default bound. */
    content_join( folder, L"layout-size", root );
    content_join( root, L"MicrosoftGame.Config", file );
    length = layout_build( text, 12 * 1024 * 1024, 1, 2, CONTENT_XML_LIMIT, NULL );
    CHECK( "layout-config-oversized-written", layout_write( file, text, length ) );
    CHECK( "layout-config-default-bound-rejected", !content_read_xml( file ) && !content_load( root, &package ) );
    free( text );
}

static void test_deployed_dlc_containers()
{
    configure( main_config );
    const char *masters[] = { "ShatteredSpace", "SFBGS050" };
    for ( unsigned i = 0; i < 2; ++i )
    {
        /* Reduced page/file groups from #517 with synthetic file contents. */
        const WCHAR *name = i ? L"flat-armada" : L"flat-shattered";
        WCHAR root[MAX_PATH], data[MAX_PATH], file[MAX_PATH], path[MAX_PATH], manifest[MAX_PATH], nested[MAX_PATH];
        content_package package{};
        fixture( name, i ? "Nexus.Armada" : "Nexus.Shattered", i ? "D0000000000C" : "D0000000000B",
                 "Nexus.Base", "B00000000001", 0x81 + i, FALSE );
        content_join( folder, name, root );
        content_join( root, L"Data", data );
        CHECK( "deployed-dlc-data", CreateDirectoryW( data, NULL ) );
        swprintf( path, MAX_PATH, L"layout_%08x-1111-2222-3333-444444444444.xml", 0x81 + i );
        content_join( root, path, manifest );
        std::string header = "<Package><Chunk Id=\"1001\" Tags=\"OmitFromDisc\">"
            "<FileGroup SourcePath=\".\\\" DestinationPath=\".\\Data\" Include=\"DelocalizedESM\\";
        header += masters[i];
        header += "*.esm\"/>";
        if ( i )
            header += R"(<FileGroup SourcePath=".\" DestinationPath=".\Data" Include="DelocalizedESM\BlueprintShips-SFBGS050*.esm"/>)";
        header += R"(<FileGroup SourcePath=".\" DestinationPath=".\Data" Include="* - Main*.ba2"/></Chunk>)";
        const std::string layout = header + R"(<Chunk Id="1002" Marker="Launch">
            <FileGroup SourcePath="." DestinationPath="." Include="*.Config"/>
            <FileGroup SourcePath="." DestinationPath="." Include="*.xvd"/></Chunk></Package>)";
        write_text( manifest, layout.c_str() );

        const WCHAR *first = i ? L"SFBGS050.esm" : L"ShatteredSpace.esm";
        const WCHAR *last = i ? L"BlueprintShips-SFBGS050.esm" : first;
        content_join( data, first, path ); write_text( path, "master" );
        if ( i ) { content_join( data, last, path ); write_text( path, "ships" ); }
        content_join( data, L"Fixture - Main.ba2", file ); write_text( file, "archive" );
        CHECK( "deployed-dlc-discovery", content_load( root, &package ) && package.content );
        if ( !package.content || !package.identifier[0] ) continue;
        package_mount_plan plan;
        const std::wstring target = std::wstring( L"Data\\" ) + last;
        CHECK( "deployed-dlc-flat-mount-projection",
               package_mount_read_plan( package, plan ) == S_OK && plan.files.size() == 3 + i &&
               plan.destinations.count( target ) && plan.files[plan.destinations.at( target )].source == path );

        CHECK( "deployed-dlc-root", SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", root ) );
        chunk_snapshot *snapshot = NULL;
        CHECK( "deployed-dlc-chunks-ready", chunks_load( package.identifier, TRUE, &snapshot ) == S_OK &&
               snapshot && snapshot->count == 2 && snapshot->file_count == 3 + i &&
               snapshot->chunks[0].availability == XPackageChunkAvailability::Ready &&
               snapshot->chunks[1].availability == XPackageChunkAvailability::Ready );
        chunks_free( snapshot );

        content_package rejected{};
        CHECK( "deployed-dlc-remove-essential-master", DeleteFileW( path ) );
        package_mount_plan missing_master;
        CHECK( "deployed-dlc-missing-essential-master",
               !content_load( root, &rejected ) && FAILED( package_mount_read_plan( package, missing_master ) ) );
        write_text( path, "master restored" );
        CHECK( "deployed-dlc-remove-essential-archive", DeleteFileW( file ) );
        package_mount_plan missing_archive;
        CHECK( "deployed-dlc-missing-essential-archive",
               !content_load( root, &rejected ) && FAILED( package_mount_read_plan( package, missing_archive ) ) );
        write_text( file, "archive restored" );

        content_join( data, L"DelocalizedESM", nested );
        CHECK( "deployed-dlc-nested-declared", CreateDirectoryW( nested, NULL ) );
        CHECK( "deployed-dlc-no-flat-fallback-when-directory-exists", !content_load( root, &rejected ) );
        CHECK( "deployed-dlc-remove-empty-directory", RemoveDirectoryW( nested ) );
        const std::string wrong_chunk = header + R"(<Chunk Id="1002" Marker="Other">
            <FileGroup SourcePath="." DestinationPath="." Include="*.Config"/>
            <FileGroup SourcePath="." DestinationPath="." Include="*.xvd"/></Chunk></Package>)";
        write_text( manifest, wrong_chunk.c_str() );
        CHECK( "deployed-dlc-required-xvd-outside-launch", !content_load( root, &rejected ) );
        write_text( manifest, layout.c_str() );
        content_join( root, L"container.xvd", file ); write_text( file, "synthetic container" );
        package_mount_plan with_xvd;
        CHECK( "deployed-dlc-present-xvd-not-omitted",
               content_load( root, &rejected ) && package_mount_read_plan( package, with_xvd ) == S_OK &&
               with_xvd.files.size() == 4 + i && with_xvd.destinations.count( L"container.xvd" ) );
        CHECK( "deployed-dlc-present-xvd-counted",
               chunks_load( package.identifier, TRUE, &snapshot ) == S_OK && snapshot &&
               snapshot->chunks[1].availability == XPackageChunkAvailability::Ready && snapshot->file_count == 4 + i );
        chunks_free( snapshot );
        CHECK( "deployed-dlc-remove-container-file", DeleteFileW( file ) );
        CHECK( "deployed-dlc-wrong-container-type-created", CreateDirectoryW( file, NULL ) );
        package_mount_plan wrong_container;
        CHECK( "deployed-dlc-present-container-must-be-file",
               !content_load( root, &rejected ) && FAILED( package_mount_read_plan( package, wrong_container ) ) );
        CHECK( "deployed-dlc-remove-container-directory", RemoveDirectoryW( file ) );
        write_text( file, "synthetic container" );

        content_join( root, L"DelocalizedESM", nested );
        CHECK( "deployed-dlc-source-directory", CreateDirectoryW( nested, NULL ) );
        content_join( nested, first, path ); write_text( path, "source master" );
        if ( i ) { content_join( nested, last, path ); write_text( path, "source ships" ); }
        content_join( root, L"Fixture - Main.ba2", file ); write_text( file, "source archive" );
        package_mount_plan hybrid;
        CHECK( "deployed-dlc-complete-declared-source-wins-over-flat",
               content_load( root, &rejected ) && !rejected.extracted_layout &&
               package_mount_read_plan( package, hybrid ) == S_OK && hybrid.destinations.count( target ) &&
               hybrid.files[hybrid.destinations.at( target )].source == path );
        content_join( root, L"Data-not-deployed", path );
        CHECK( "deployed-dlc-hide-destination", MoveFileW( data, path ) );
        CHECK( "deployed-dlc-source-only-detects-and-keeps-legacy-chunk-status",
               content_load( root, &rejected ) && chunks_load( package.identifier, FALSE, &snapshot ) == S_OK &&
               snapshot && snapshot->chunks[0].availability == XPackageChunkAvailability::Unavailable );
        chunks_free( snapshot );
    }
    SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", NULL );
}

int main( int argc, char **argv )
{
    WCHAR temporary[MAX_PATH];
    if ( argc >= 2 && ( !strcmp( argv[1], "--chunks-current" ) || !strcmp( argv[1], "--chunks-missing" ) ) )
    {
        actual_runtime( argv[1], argc < 3 || strcmp( argv[2], "--kind-unknown" ) );
        printf( "CHUNK CHILD CHECKS %u FAILURES %u\n", checks, failures );
        return failures ? 1 : 0;
    }
    if ( argc == 2 && !strcmp( argv[1], "--hosted-dlc-projection" ) )
    {
        test_hosted_projection();
        printf( "HOSTED DLC CHECKS %u FAILURES %u\n", checks, failures );
        return failures ? 1 : 0;
    }
    GetTempPathW( MAX_PATH, temporary );
    swprintf( folder, MAX_PATH, L"%lsnexus-content-%lu-%lu", temporary, GetCurrentProcessId(), GetTickCount() );
    CHECK( "fixture-directory", CreateDirectoryW( folder, NULL ) );
    if ( argc == 2 && !strcmp( argv[1], "--deployed-dlc-containers-only" ) )
    {
        test_deployed_dlc_containers();
        printf( "CHECKS %u FAILURES %u\n", checks, failures );
        return failures ? 1 : 0;
    }
    if ( argc == 2 && !strcmp( argv[1], "--dlc-inputs-only" ) )
    {
        test_mount_exclude();
        printf( "CHECKS %u FAILURES %u\n", checks, failures );
        return failures ? 1 : 0;
    }
    /* The deployed destination/host-source fixture is intentionally isolated
     * from the auth/runtime DLL path: it exercises discovery, enumeration,
     * chunk lookup and the private mount projection only. */
    if ( argc == 2 && !strcmp( argv[1], "--deployed-destination-only" ) )
    {
        configure( main_config );
        SetEnvironmentVariableW( L"XODUS_CONTENT_ROOTS", folder );
        test_deployed_destination();
        test_deployed_host_source();
        printf( "CHECKS %u FAILURES %u\n", checks, failures );
        return failures ? 1 : 0;
    }
    /* The layout-size bound is independent of auth, licensing and the runtime
     * DLL: it exercises only the real XML reader, discovery, enumeration and
     * the chunk group bound. */
    if ( argc == 2 && !strcmp( argv[1], "--large-layout-only" ) )
    {
        test_layout_size();
        printf( "CHECKS %u FAILURES %u\n", checks, failures );
        return failures ? 1 : 0;
    }
    helpers();
    actual_runtime( NULL );
    current_fixtures();
    test_mount_projection();
    test_mount_exclude();
    test_deployed_destination();
    test_deployed_host_source();
    test_layout_size();
    test_deployed_dlc_containers();
    printf( "CHECKS %u FAILURES %u\n", checks, failures );
    return failures ? 1 : 0;
}
