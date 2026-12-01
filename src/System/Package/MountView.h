// SPDX-License-Identifier: LGPL-2.1-or-later
#pragma once

#include "../User/BackendRequest.h"

/* The Linux launcher may provide a private projection broker. No broker or
 * failed setup falls back to the existing isolated copy. The accepted stream
 * is the lifetime token, including on process exit or async cancellation. */
struct package_view_stream
{
    SOCKET value = INVALID_SOCKET;
    BOOL started = FALSE;
    void finish( bool wait_for_cleanup = false )
    {
        if ( value != INVALID_SOCKET )
        {
            if ( wait_for_cleanup && !shutdown( value, SD_SEND ) )
                backend_deadline( 1000 ).wait( value, false );
            closesocket( value );
            value = INVALID_SOCKET;
        }
        if ( started ) { WSACleanup(); started = FALSE; }
    }
    ~package_view_stream() { finish(); }
    package_view_stream() = default;
    package_view_stream( const package_view_stream & ) = delete;
    package_view_stream &operator=( const package_view_stream & ) = delete;

    bool alive() const
    {
        if ( value == INVALID_SOCKET ) return true;
        char response;
        return recv( value, &response, 1, MSG_PEEK ) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK;
    }
};

static bool package_view_relative( const WCHAR *path, std::string &out )
{
    const int size = WideCharToMultiByte( CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, NULL, 0, NULL, NULL );
    if ( size < 2 || size > 4096 ) return false;
    out.resize( size );
    if ( !WideCharToMultiByte( CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, out.data(), size, NULL, NULL ) ) return false;
    out.resize( size - 1 );
    for ( auto &c : out ) if ( c == '\\' ) c = '/';
    return true;
}

static bool package_view_open( const content_package &package, const package_mount_plan &plan,
                               const WCHAR *nonce, package_view_stream &out )
{
    /* Some shipped Wine engines do not support AF_UNIX from Windows. This
     * per-launch authenticated endpoint is always IPv4 loopback, not a
     * network service or the credential/token IPC. */
    char port_text[6], key[65];
    const DWORD length = GetEnvironmentVariableA( "XODUS_DLC_VIEW_PORT", port_text, sizeof( port_text ) );
    if ( !length || length >= sizeof( port_text ) || plan.files.size() > 4096 ||
         GetEnvironmentVariableA( "XODUS_DLC_VIEW_KEY", key, sizeof( key ) ) != sizeof( key ) - 1 ) return false;
    unsigned port = 0;
    for ( DWORD i = 0; i < length; ++i )
    {
        if ( port_text[i] < '0' || port_text[i] > '9' ) return false;
        port = port * 10 + port_text[i] - '0';
    }
    if ( !port || port > 65535 ) return false;
    for ( UINT i = 0; i < sizeof( key ) - 1; ++i )
        if ( !strchr( "0123456789abcdef", key[i] ) || !key[i] ) return false;
    struct sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons( static_cast<USHORT>( port ) );
    address.sin_addr.s_addr = htonl( INADDR_LOOPBACK );

    using Convert = char *( CDECL * )( const WCHAR * );
    auto kernel = GetModuleHandleW( L"kernel32.dll" );
    auto convert = kernel ? reinterpret_cast<Convert>( GetProcAddress( kernel, "wine_get_unix_file_name" ) ) : nullptr;
    auto free_root = []( char *p ) { if ( p ) HeapFree( GetProcessHeap(), 0, p ); };
    std::unique_ptr<char, decltype( free_root )> root( convert ? convert( package.path ) : NULL, free_root );
    if ( !root || root.get()[0] != '/' || strlen( root.get() ) > 4095 ) return false;

    std::string request( "NXDLC01\n", 8 );
    auto append_le = [&]( UINT64 value, UINT bytes ) {
        while ( bytes-- ) { request += static_cast<char>( value & 0xff ); value >>= 8; }
    };
    append_le( plan.files.size(), 4 );
    append_le( strlen( root.get() ), 2 );
    request += root.get();
    for ( UINT i = 0; i < 32; ++i ) request += static_cast<char>( nonce[i] );
    const size_t prefix = wcslen( package.path );
    std::string source, destination;
    std::map<std::wstring, bool, package_mount_less> directories;
    for ( const auto &file : plan.files )
    {
        /* Wine's Windows mkdir merges equivalent directory names. A host
         * projection must not replace that with two ambiguous Unix entries. */
        for ( size_t pos = file.destination.find( L'\\' ); pos != std::wstring::npos;
              pos = file.destination.find( L'\\', pos + 1 ) )
        {
            auto ancestor = file.destination.substr( 0, pos );
            const auto prior = directories.emplace( ancestor, true ).first;
            if ( prior->first != ancestor ) return false;
        }
        if ( file.source.size() <= prefix + 1 || file.source[prefix] != '\\' ||
             file.source.compare( 0, prefix, package.path ) ||
             !package_view_relative( file.source.c_str() + prefix + 1, source ) ||
             !package_view_relative( file.destination.c_str(), destination ) )
            return false;
        append_le( source.size(), 2 );
        append_le( destination.size(), 2 );
        append_le( file.bytes, 8 );
        request += source;
        request += destination;
        if ( request.size() > 4 * 1024 * 1024 ) return false;
    }

    package_view_stream current;
    WSADATA wsa;
    if ( WSAStartup( MAKEWORD( 2, 2 ), &wsa ) ) return false;
    current.started = TRUE;
    current.value = WSASocketW( AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0,
                               WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT );
    backend_deadline deadline( 5000 );
    char status = 1;
    if ( current.value == INVALID_SOCKET ||
         !xodus_connect( current.value, reinterpret_cast<sockaddr *>( &address ), sizeof( address ), deadline ) ||
         !xodus_send( current.value, key, sizeof( key ) - 1, deadline ) ||
         !xodus_send( current.value, request.data(), static_cast<int>( request.size() ), deadline ) ||
         !xodus_recv( current.value, &status, 1, deadline ) || status ) return false;
    out.value = current.value;
    out.started = TRUE;
    current.value = INVALID_SOCKET;
    current.started = FALSE;
    return true;
}
