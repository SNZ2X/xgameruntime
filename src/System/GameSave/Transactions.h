/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Download into a private tree before replacing a usable container. Included
 * after cloud_download_into. Never chooses a winner for a sync conflict. */
/* Structural completeness is checked before the small field iterators run.
 * A partial listing must never be interpreted as authoritative deletions. This
 * does not replace the field/type/duplicate checks performed by each caller. */
static BOOL save_json_object_complete( const char *data, SIZE_T size )
{
    char stack[64];
    UINT depth = 0;
    SIZE_T i;
    BOOL quoted = FALSE, started = FALSE, complete = FALSE;
    if ( !data || !size ) return FALSE;
    for ( i = 0; i < size; i++ )
    {
        unsigned char c = data[i];
        if ( quoted )
        {
            if ( c < 32 ) return FALSE;
            if ( c == '"' )
                quoted = FALSE;
            else if ( c == '\\' )
            {
                if ( ++i == size ) return FALSE;
                if ( data[i] == 'u' )
                {
                    UINT j;
                    if ( size - i <= 4 ) return FALSE;
                    for ( j = 0; j < 4; j++ )
                        if ( !isxdigit( ( unsigned char )data[++i] ) ) return FALSE;
                }
                else if ( !data[i] || !strchr( "\"\\/bfnrt", data[i] ) )
                    return FALSE;
            }
            continue;
        }
        if ( c == ' ' || c == '\t' || c == '\r' || c == '\n' ) continue;
        if ( complete || !c ) return FALSE;
        if ( !started && c != '{' ) return FALSE;
        started = TRUE;
        if ( c == '"' )
            quoted = TRUE;
        else if ( c == '{' || c == '[' )
        {
            if ( depth == ARRAY_SIZE( stack ) ) return FALSE;
            stack[depth++] = c;
        }
        else if ( c == '}' || c == ']' )
        {
            if ( !depth || stack[--depth] != ( c == '}' ? '{' : '[' ) ) return FALSE;
            if ( !depth ) complete = TRUE;
        }
        else if ( c < 32 )
            return FALSE;
    }
    return complete && !quoted && !depth;
}

/* A first page is not an authoritative deletion set. Until continuation
 * requests are supported, reject explicit pagination before any local/cloud
 * mutation. Missing paging metadata retains the legacy service contract. */
static HRESULT save_listing_complete( const char *response, UINT32 listed )
{
    const char *p = response, *value, *paging = NULL;
    char *key;
    UINT blobs = 0, pages = 0, tokens = 0, totals = 0;
    BOOL pending = FALSE;
    UINT64 total = 0;
    const HRESULT invalid = HRESULT_FROM_WIN32( ERROR_INVALID_DATA );

    while ( json_object_next( &p, &key, &value ) )
    {
        if ( !strcmp( key, "blobs" ) ) blobs++;
        if ( !strcmp( key, "pagingInfo" ) )
        {
            paging = value;
            pages++;
        }
        free( key );
        p = json_ws( p );
        if ( *p != ',' && *p != '}' ) return invalid;
        if ( *p == ',' && *json_ws( p + 1 ) != '"' ) return invalid;
    }
    if ( blobs != 1 || pages > 1 || *json_ws( p ) != '}' ) return invalid;
    if ( !paging ) return S_OK;
    if ( !strncmp( paging, "null", 4 ) && strchr( ",}", *json_ws( paging + 4 ) ) ) return S_OK;
    if ( *paging != '{' ) return invalid;

    p = paging;
    while ( json_object_next( &p, &key, &value ) )
    {
        BOOL token = !strcmp( key, "continuationToken" ), count = !strcmp( key, "totalItems" );
        free( key );
        p = json_ws( p );
        if ( *p != ',' && *p != '}' ) return invalid;
        if ( *p == ',' && *json_ws( p + 1 ) != '"' ) return invalid;
        if ( token )
        {
            if ( ++tokens > 1 ) return invalid;
            if ( *value == '"' )
                pending = value[1] != '"';
            else if ( strncmp( value, "null", 4 ) || !strchr( ",}", *json_ws( value + 4 ) ) )
                return invalid;
        }
        if ( count )
        {
            const char *number = value;
            if ( ++totals > 1 || *number < '0' || *number > '9' ) return invalid;
            if ( *number == '0' && number[1] >= '0' && number[1] <= '9' ) return invalid;
            while ( *number >= '0' && *number <= '9' )
            {
                total = total * 10 + *number++ - '0';
                if ( total > UINT_MAX ) return invalid;
            }
            if ( !strchr( ",}", *json_ws( number ) ) ) return invalid;
        }
    }
    p = json_ws( p );
    if ( *p == '{' ) p = json_ws( p + 1 );
    if ( *p != '}' ) return invalid;
    if ( pending || ( totals && total > listed ) ) return HRESULT_FROM_WIN32( ERROR_MORE_DATA );
    return totals && total != listed ? invalid : S_OK;
}

/* A warm session skipped its initialization listing. Before any blob or
 * manifest PUT, prove under the server lease that the container still has the
 * baseline this snapshot was built on. An absent expected baseline is only
 * accepted from a complete authoritative listing with a valid timestamp on
 * the exact target container; unrelated atom entries need none. An existing
 * cloud container is never overwritten merely because our local baseline is
 * missing. A mismatch keeps the local dirty revision and defers to
 * the existing cold reconciliation/conflict flow on a later cold start. */
static HRESULT save_verify_remote_baseline( struct XGameSaveProvider *provider, const container_state *state )
{
    BYTE *buffer = NULL;
    SIZE_T size = 0;
    DWORD status = 0;
    UINT listed = 0, found = 0;
    const char *items;
    char *match_time = NULL;
    HRESULT hr;

    if ( !provider->cloud ) return S_FALSE;
    hr = cloud_request( provider, "GET", "", NULL, NULL, 0, &status, &buffer, &size );
    if ( SUCCEEDED( hr ) && status == 404 )
    {
        free( buffer );
        buffer = ( BYTE * )strdup( "{\"blobs\":[]}" );
        size = buffer ? strlen( ( char * )buffer ) : 0;
        status = 200;
    }
    if ( SUCCEEDED( hr ) && ( status != 200 || !buffer || !size || !save_json_object_complete( ( char * )buffer, size ) ||
         !( items = json_find( ( char * )buffer, "blobs" ) ) || *items != '[' ) )
        hr = E_FAIL;
    if ( SUCCEEDED( hr ) )
    {
        for ( items = json_ws( items + 1 ); *items != ']'; )
        {
            const char *end = *items == '{' ? json_skip( items ) : NULL;
            char *file = NULL, *time = NULL;
            if ( !end || end <= items || end[-1] != '}' || !( file = json_find_string( items, "fileName" ) ) )
            { hr = E_FAIL; break; }
            listed++;
            SIZE_T length = strlen( state->name );
            if ( strlen( file ) == length + 10 && !strncmp( file, state->name, length ) &&
                 !strcmp( file + length, ",savedgame" ) )
            {
                /* Only the target savedgame needs a timestamp. Unrelated
                 * entries may be atom objects (for example "Other,binary"). */
                time = json_find_string( items, "clientFileTime" );
                if ( !time || !*time || !parse_iso_time( time ) )
                {
                    free( file ); free( time ); hr = E_FAIL; break;
                }
                if ( ++found != 1 || !( match_time = strdup( time ) ) )
                {
                    free( file ); free( time ); hr = found > 1 ? E_GS_CONTAINER_NOT_IN_SYNC : E_OUTOFMEMORY; break;
                }
            }
            free( file ); free( time );
            items = json_ws( end );
            if ( *items == ',' && *json_ws( items + 1 ) == '{' ) items = json_ws( items + 1 );
            else if ( *items != ']' ) { hr = E_FAIL; break; }
        }
        if ( SUCCEEDED( hr ) ) hr = save_listing_complete( ( char * )buffer, listed );
        if ( SUCCEEDED( hr ) )
        {
            if ( state->remote[0] )
            {
                if ( found != 1 || !match_time || strcmp( match_time, state->remote ) )
                    hr = E_GS_CONTAINER_NOT_IN_SYNC;
            }
            else if ( found )
                hr = E_GS_CONTAINER_NOT_IN_SYNC;
        }
    }
    free( match_time );
    free( buffer );
    return hr;
}

static HRESULT cloud_download( struct XGameSaveProvider *provider, const char *name, const char *display,
                               const char *remote_time, const container_state *expected = NULL, BOOL expected_exists = FALSE )
{
    save_version_guard version( provider, name, expected, expected_exists );
    if ( FAILED( version.status() ) ) return version.status();
    struct XGameSaveProvider incoming = { 0 };
    char source[2048], target[2048], recovery[2048], guid_text[64];
    WCHAR stage_wide[4096], source_wide[4096], target_wide[4096], recovery_wide[4096], guid_wide[40];
    GUID guid;
    DWORD attributes, error;
    BOOL exists;
    HRESULT hr;

    if ( FAILED( hr = CoCreateGuid( &guid ) ) ) return hr;
    if ( !StringFromGUID2( guid, guid_wide, ARRAY_SIZE( guid_wide ) ) ||
         !WideCharToMultiByte( CP_UTF8, 0, guid_wide, -1, guid_text, sizeof( guid_text ), NULL, NULL ) )
        return E_FAIL;
    if ( snprintf( incoming.root, sizeof( incoming.root ), "%s\\.incoming-%s", provider->root, guid_text ) >=
             sizeof( incoming.root ) ||
         !container_dir( provider, name, target, sizeof( target ) ) ||
         snprintf( recovery, sizeof( recovery ), "%s\\.recovery-%s-%s", provider->root, strrchr( target, '\\' ) + 1,
                   guid_text ) >= sizeof( recovery ) )
        return E_GS_INVALID_CONTAINER_NAME;
    if ( !save_wide_path( incoming.root, stage_wide ) || !save_wide_path( target, target_wide ) ||
         !save_wide_path( recovery, recovery_wide ) )
        return E_GS_INVALID_CONTAINER_NAME;
    if ( FAILED( hr = files_mkdir( provider->root ) ) ) return hr;
    /* Exclusive creation: never clean or reuse a pre-existing staging tree. */
    if ( !CreateDirectoryW( stage_wide, NULL ) ) return HRESULT_FROM_WIN32( GetLastError() );
    incoming.transport = provider->transport;
    incoming.user = provider->user;
    incoming.auth = provider->auth ? strdup( provider->auth ) : NULL;
    if ( provider->auth && !incoming.auth ) { hr = E_OUTOFMEMORY; goto done; }
    incoming.files = provider->files;
    strcpy( incoming.base, provider->base );
    hr = cloud_download_into( &incoming, name, display, remote_time );
    if ( FAILED( hr ) ) goto done;
    if ( !container_dir( &incoming, name, source, sizeof( source ) ) || !save_wide_path( source, source_wide ) )
    {
        hr = E_OUTOFMEMORY;
        goto done;
    }
    {
    save_cs_lock local( &provider->cs ); save_root_lock root( provider );
    if ( FAILED( hr = root.status ) || FAILED( hr = version.check() ) ) goto done;
    attributes = GetFileAttributesW( target_wide );
    error = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
    exists = attributes != INVALID_FILE_ATTRIBUTES;
    if ( exists && !( attributes & FILE_ATTRIBUTE_DIRECTORY ) )
    {
        hr = HRESULT_FROM_WIN32( ERROR_DIRECTORY );
        goto done;
    }
    if ( !exists && error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND )
    {
        hr = HRESULT_FROM_WIN32( error );
        goto done;
    }
    if ( exists && !MoveFileExW( target_wide, recovery_wide, MOVEFILE_WRITE_THROUGH ) )
    {
        hr = HRESULT_FROM_WIN32( GetLastError() );
        goto done;
    }
    if ( !MoveFileExW( source_wide, target_wide, MOVEFILE_WRITE_THROUGH ) )
    {
        hr = HRESULT_FROM_WIN32( GetLastError() );
        if ( exists && !MoveFileExW( recovery_wide, target_wide, MOVEFILE_WRITE_THROUGH ) )
            ERR( "save replacement rollback failed; the previous container is retained in its recovery directory.\n" );
        goto done;
    }
    /* Keep the previous container for recovery. Leading-dot transaction trees
     * are excluded by both providers' local/cloud enumeration rules. */
    }
done:
    free( incoming.auth );
    delete_directory( incoming.root );
    return hr;
}
