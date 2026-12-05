/* SPDX-License-Identifier: LGPL-2.1-or-later
 * License verification and public metadata stay inside the runtime. The only
 * credential operation is the existing StoreLicenseTokenRequest bridge. */
#include <wincrypt.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <math.h>

static HRESULT receipt_json( const BYTE *bytes, SIZE_T size, IJsonObject **out )
{
    IJsonValueStatics *statics = NULL;
    IJsonValue *value = NULL;
    HSTRING name = NULL, text = NULL;
    WCHAR *wide = NULL;
    int length;
    HRESULT hr = E_UNEXPECTED;
    *out = NULL;
    if ( !bytes || !size || size > 4 * 1024 * 1024 || memchr( bytes, 0, size ) ) return hr;
    length = MultiByteToWideChar( CP_UTF8, MB_ERR_INVALID_CHARS, ( char * )bytes, size, NULL, 0 );
    if ( !length ) return hr;
    if ( !( wide = static_cast<std::remove_reference_t<decltype( wide )>>( calloc( length, sizeof( WCHAR ) ) ) ) )
        return E_OUTOFMEMORY;
    MultiByteToWideChar( CP_UTF8, MB_ERR_INVALID_CHARS, ( char * )bytes, size, wide, length );
    if ( FAILED( hr = WindowsCreateString( RuntimeClass_Windows_Data_Json_JsonValue,
                                           wcslen( RuntimeClass_Windows_Data_Json_JsonValue ), &name ) ) ||
         FAILED( hr = RoGetActivationFactory( name, __uuidof( IJsonValueStatics ), ( void ** )&statics ) ) ||
         FAILED( hr = WindowsCreateString( wide, length, &text ) ) ||
         FAILED( hr = ( statics )->Parse( text, &value ) ) )
        goto done;
    hr = ( value )->GetObject( out );
done:
    if ( value ) ( value )->Release();
    if ( statics ) ( statics )->Release();
    WindowsDeleteString( name );
    WindowsDeleteString( text );
    free( wide );
    return hr;
}

#define RECEIPT_GETTER( name, sdk, type )                                                                              \
    static HRESULT receipt_get_##name( IJsonObject *obj, const WCHAR *key, type *out )                                 \
    {                                                                                                                  \
        HSTRING text;                                                                                                  \
        HRESULT hr = WindowsCreateString( key, wcslen( key ), &text );                                                 \
        if ( SUCCEEDED( hr ) )                                                                                         \
        {                                                                                                              \
            hr = obj->GetNamed##sdk( text, out );                                                                      \
            WindowsDeleteString( text );                                                                               \
        }                                                                                                              \
        return hr;                                                                                                     \
    }
RECEIPT_GETTER( string, String, HSTRING )
RECEIPT_GETTER( number, Number, double )
RECEIPT_GETTER( array, Array, IJsonArray * )
RECEIPT_GETTER( object, Object, IJsonObject * )
RECEIPT_GETTER( boolean, Boolean, boolean )
#undef RECEIPT_GETTER

static HRESULT receipt_array_size( IJsonArray *array, UINT32 *size )
{
    IVector_IJsonValue *vector;
    HRESULT hr = ( array )->QueryInterface( __uuidof( IVector_IJsonValue ), ( void ** )&vector );
    if ( SUCCEEDED( hr ) )
    {
        hr = ( vector )->get_Size( size );
        ( vector )->Release();
    }
    return hr;
}

static char *receipt_string( IJsonObject *obj, const WCHAR *name, UINT32 limit )
{
    HSTRING text;
    UINT32 length;
    const WCHAR *wide;
    char *result = NULL;
    int size;
    if ( FAILED( receipt_get_string( obj, name, &text ) ) ) return NULL;
    wide = WindowsGetStringRawBuffer( text, &length );
    if ( length > limit ) goto done;
    for ( UINT32 i = 0; i < length; i++ )
        if ( !wide[i] ) goto done;
    size = WideCharToMultiByte( CP_UTF8, WC_ERR_INVALID_CHARS, wide, length, NULL, 0, NULL, NULL );
    if ( length && !size ) goto done;
    if ( !( result = static_cast<std::remove_reference_t<decltype( result )>>( calloc( size + 1, 1 ) ) ) ) goto done;
    if ( size ) WideCharToMultiByte( CP_UTF8, WC_ERR_INVALID_CHARS, wide, length, result, size, NULL, NULL );
done:
    WindowsDeleteString( text );
    return result;
}

static HRESULT receipt_decode( const char *text, SIZE_T length, BOOL url, BYTE **out, DWORD *size )
{
    SIZE_T i, padded, padding = 0;
    char *copy;
    HRESULT hr = E_UNEXPECTED;
    *out = NULL;
    *size = 0;
    if ( !length || length > 64000 || length % 4 == 1 ) return hr;
    padded = ( length + 3 ) & ~3;
    if ( !( copy = static_cast<std::remove_reference_t<decltype( copy )>>( calloc( padded + 1, 1 ) ) ) )
        return E_OUTOFMEMORY;
    for ( i = 0; i < length; i++ )
    {
        char c = text[i];
        if ( padding && c != '=' ) goto done;
        if ( ( c >= 'a' && c <= 'z' ) || ( c >= 'A' && c <= 'Z' ) || ( c >= '0' && c <= '9' ) )
            copy[i] = c;
        else if ( url && ( c == '-' || c == '_' ) )
            copy[i] = c == '-' ? '+' : '/';
        else if ( !url && ( c == '+' || c == '/' ) )
            copy[i] = c;
        else if ( !url && c == '=' && i >= length - 2 && length % 4 == 0 )
        {
            copy[i] = c;
            padding++;
        }
        else
            goto done;
    }
    for ( i = length; i < padded; i++ )
        copy[i] = '=';
    /* This Wine base rejects CRYPT_STRING_STRICT. Validate alphabet, padding
     * and decoded length here instead of relaxing the input contract. */
    if ( !CryptStringToBinaryA( copy, padded, CRYPT_STRING_BASE64, NULL, size, NULL, NULL ) ) goto done;
    if ( *size != padded / 4 * 3 - ( padding ? padding : padded - length ) ) goto done;
    if ( !( *out = static_cast<std::remove_reference_t<decltype( *out )>>( calloc( *size + 1, 1 ) ) ) )
    {
        hr = E_OUTOFMEMORY;
        goto done;
    }
    if ( !CryptStringToBinaryA( copy, padded, CRYPT_STRING_BASE64, *out, size, NULL, NULL ) )
    {
        free( *out );
        *out = NULL;
        goto done;
    }
    hr = S_OK;
done:
    free( copy );
    return hr;
}

/* Fixed official hosts only, normal certificate/hostname verification, no
 * redirects or arbitrary token URLs. No Authorization or receipt is sent here. */
#include "PublicMetadata.h"
static HRESULT receipt_public_get( const WCHAR *host, const WCHAR *path, SIZE_T limit, BYTE **out, SIZE_T *length )
{
    return nexus::store::FetchPublicMetadata( host, path, limit, out, length );
}

static BOOL receipt_cert_id( const char *id )
{
    UINT32 i;
    if ( !id || strlen( id ) != 40 ) return FALSE;
    for ( i = 0; i < 40; i++ )
        if ( !( ( id[i] >= 'A' && id[i] <= 'F' ) || ( id[i] >= '0' && id[i] <= '9' ) ) ) return FALSE;
    return TRUE;
}

/* cert bytes must come from the fixed Microsoft endpoint in production. Tests
 * call this pure validator with their own synthetic key, never change trust. */
static HRESULT receipt_verify( const char *jwt, const char *nonce, const char *cert_id, const BYTE *certificate,
                               DWORD certificate_size, IJsonObject **claim, UINT64 *expiry )
{
    const char *dot = strchr( jwt, '.' ), *second;
    BYTE *header = NULL, *payload = NULL, *signature = NULL, *claim_bytes = NULL;
    DWORD header_size, payload_size, signature_size, claim_size;
    IJsonObject *head = NULL, *body = NULL, *data = NULL;
    char *alg = NULL, *issuer = NULL, *audience = NULL, *encoded = NULL, *challenge = NULL, *id = NULL;
    PCCERT_CONTEXT cert = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    BCRYPT_PKCS1_PADDING_INFO padding = { BCRYPT_SHA256_ALGORITHM };
    BYTE digest[32], thumbprint[20];
    DWORD thumbprint_size = sizeof( thumbprint );
    char hex[41];
    UINT32 i, stage = 0;
    double exp, nbf;
    UINT64 now = time( NULL );
    HRESULT hr = E_ACCESSDENIED;
    *claim = NULL;
    if ( !dot || !( second = strchr( dot + 1, '.' ) ) || strchr( second + 1, '.' ) || strlen( jwt ) > 48000 ||
         !receipt_cert_id( cert_id ) )
        return hr;
    if ( FAILED( receipt_decode( jwt, dot - jwt, TRUE, &header, &header_size ) ) ||
         FAILED( receipt_decode( dot + 1, second - dot - 1, TRUE, &payload, &payload_size ) ) ||
         FAILED( receipt_decode( second + 1, strlen( second + 1 ), TRUE, &signature, &signature_size ) ) ||
         FAILED( receipt_json( header, header_size, &head ) ) ||
         FAILED( receipt_json( payload, payload_size, &body ) ) )
        goto done;
    stage = 1;
    if ( !( alg = receipt_string( head, L"alg", 16 ) ) || strcmp( alg, "RS256" ) ) goto done;
    stage = 2;
    if ( !( cert = CertCreateCertificateContext( X509_ASN_ENCODING, certificate, certificate_size ) ) ||
         CertVerifyTimeValidity( NULL, cert->pCertInfo ) ||
         !CryptHashCertificate( 0, CALG_SHA1, 0, certificate, certificate_size, thumbprint, &thumbprint_size ) ||
         thumbprint_size != 20 )
        goto done;
    stage = 3;
    for ( i = 0; i < 20; i++ )
        sprintf( hex + 2 * i, "%02X", thumbprint[i] );
    if ( strcmp( hex, cert_id ) ||
         !CryptImportPublicKeyInfoEx2( X509_ASN_ENCODING, &cert->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &key ) ||
         BCryptOpenAlgorithmProvider( &algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0 ) ||
         BCryptCreateHash( algorithm, &hash, nullptr, 0, nullptr, 0, 0 ) ||
         BCryptHashData( hash, ( BYTE * )jwt, second - jwt, 0 ) ||
         BCryptFinishHash( hash, digest, sizeof( digest ), 0 ) ||
         BCryptVerifySignature( key, &padding, digest, sizeof( digest ), signature, signature_size, BCRYPT_PAD_PKCS1 ) )
        goto done;
    stage = 4;
    issuer = receipt_string( body, L"iss", 128 );
    audience = receipt_string( body, L"aud", 128 );
    if ( !issuer || strcmp( issuer, "LicensingFD" ) || !audience || strcmp( audience, "SDK/ISV" ) ||
         FAILED( receipt_get_number( body, L"exp", &exp ) ) || FAILED( receipt_get_number( body, L"nbf", &nbf ) ) ||
         !isfinite( exp ) || !isfinite( nbf ) || exp != floor( exp ) || nbf != floor( nbf ) || nbf < 0 ||
         nbf > now + 60 || exp <= now || exp > 9007199254740991.0 || exp <= nbf )
        goto done;
    stage = 5;
    encoded = receipt_string( body, L"LicenseTokenClaim", 64000 );
    if ( !encoded || FAILED( receipt_decode( encoded, strlen( encoded ), FALSE, &claim_bytes, &claim_size ) ) )
        goto done;
    /* Microsoft permits a short non-JSON prefix before the first '{'. */
    for ( i = 0; i < claim_size && claim_bytes[i] != '{'; i++ )
        ;
    if ( i > 64 || i == claim_size || FAILED( receipt_json( claim_bytes + i, claim_size - i, &data ) ) ) goto done;
    challenge = receipt_string( data, L"customDeveloperString", 128 );
    id = receipt_string( data, L"certificateId", 40 );
    stage = 6;
    if ( !challenge || strcmp( challenge, nonce ) || !id || strcmp( id, cert_id ) ) goto done;
    *expiry = exp;
    *claim = data;
    data = NULL;
    hr = S_OK;
done:
    if ( FAILED( hr ) ) ( void )0;
    if ( hash ) BCryptDestroyHash( hash );
    if ( algorithm ) BCryptCloseAlgorithmProvider( algorithm, 0 );
    if ( key ) BCryptDestroyKey( key );
    if ( cert ) CertFreeCertificateContext( cert );
    if ( head ) ( head )->Release();
    if ( body ) ( body )->Release();
    if ( data ) ( data )->Release();
    free( header );
    free( payload );
    free( signature );
    free( claim_bytes );
    free( alg );
    free( issuer );
    free( audience );
    free( encoded );
    free( challenge );
    free( id );
    return hr;
}

/* One worker-owned slot per entitlement operation, never a claim/permission cache.
 * Only a completely verified receipt may admit DER. Every hit verifies again. */
struct receipt_certificate_cache
{
    char id[41];
    BYTE *der;
    DWORD size;
};

static HRESULT receipt_load( const char *jwt, const char *nonce, IJsonObject **claim, UINT64 *expiry,
                             receipt_certificate_cache *cache = nullptr )
{
    const char *dot = strchr( jwt, '.' ), *second;
    BYTE *payload = NULL, *decoded = NULL, *document = NULL, *der = NULL;
    DWORD payload_size, decoded_size, der_size;
    SIZE_T size;
    IJsonObject *body = NULL, *data = NULL, *cert_json = NULL;
    char *encoded = NULL, *id = NULL, *certificate = NULL;
    WCHAR path[160];
    UINT32 i;
    HRESULT hr = E_ACCESSDENIED;
    if ( !dot || !( second = strchr( dot + 1, '.' ) ) || strlen( jwt ) > 48000 ) return hr;
    if ( FAILED( receipt_decode( dot + 1, second - dot - 1, TRUE, &payload, &payload_size ) ) ||
         FAILED( receipt_json( payload, payload_size, &body ) ) )
        goto done;
    encoded = receipt_string( body, L"LicenseTokenClaim", 64000 );
    if ( !encoded || FAILED( receipt_decode( encoded, strlen( encoded ), FALSE, &decoded, &decoded_size ) ) ) goto done;
    for ( i = 0; i < decoded_size && decoded[i] != '{'; i++ )
        ;
    if ( i > 64 || i == decoded_size || FAILED( receipt_json( decoded + i, decoded_size - i, &data ) ) ) goto done;
    id = receipt_string( data, L"certificateId", 40 );
    if ( !receipt_cert_id( id ) ) goto done;
    if ( cache && cache->der && !strcmp( cache->id, id ) )
    {
        hr = receipt_verify( jwt, nonce, id, cache->der, cache->size, claim, expiry );
        goto done;
    }
    /* Explicit narrow arguments, independent of the CRT's wide %S convention. */
    if ( swprintf( path, ARRAY_SIZE( path ), L"/v8.0/licenseToken/fullCertificate/%hs", id ) < 0 )
    {
        hr = E_UNEXPECTED;
        goto done;
    }
    if ( FAILED( hr = receipt_public_get( L"licensing.mp.microsoft.com", path, 64000, &document, &size ) ) ) goto done;
    /* The current official endpoint returns {certificate:base64-DER}. */
    hr = E_ACCESSDENIED;
    if ( FAILED( receipt_json( document, size, &cert_json ) ) ||
         !( certificate = receipt_string( cert_json, L"certificate", 32000 ) ) ||
         FAILED( receipt_decode( certificate, strlen( certificate ), FALSE, &der, &der_size ) ) )
        goto done;
    hr = receipt_verify( jwt, nonce, id, der, der_size, claim, expiry );
    if ( SUCCEEDED( hr ) && cache )
    {
        free( cache->der );
        cache->der = der; cache->size = der_size;
        memcpy( cache->id, id, sizeof( cache->id ) );
        der = nullptr;
    }
done:
    if ( body ) ( body )->Release();
    if ( data ) ( data )->Release();
    if ( cert_json ) ( cert_json )->Release();
    free( payload );
    free( decoded );
    free( document );
    free( der );
    free( encoded );
    free( id );
    free( certificate );
    return hr;
}

static HRESULT receipt_date( const char *text, UINT64 *out )
{
    SYSTEMTIME st = { 0 };
    FILETIME ft;
    ULARGE_INTEGER ticks;
    unsigned year, month, day, hour, minute, second;
    int length = 0;
    const char *suffix;
    if ( !text ||
         sscanf( text, "%4u-%2u-%2uT%2u:%2u:%2u%n", &year, &month, &day, &hour, &minute, &second, &length ) != 6 )
        return E_UNEXPECTED;
    suffix = text + length;
    if ( *suffix == '.' )
    {
        suffix++;
        if ( *suffix < '0' || *suffix > '9' ) return E_UNEXPECTED;
        while ( *suffix >= '0' && *suffix <= '9' )
            suffix++;
    }
    if ( strcmp( suffix, "Z" ) && strcmp( suffix, "+00:00" ) ) return E_UNEXPECTED;
    st.wYear = year;
    st.wMonth = month;
    st.wDay = day;
    st.wHour = hour;
    st.wMinute = minute;
    st.wSecond = second;
    if ( !SystemTimeToFileTime( &st, &ft ) ) return E_UNEXPECTED;
    ticks.LowPart = ft.dwLowDateTime;
    ticks.HighPart = ft.dwHighDateTime;
    if ( ticks.QuadPart < 116444736000000000ULL ) return E_UNEXPECTED;
    *out = ( ticks.QuadPart - 116444736000000000ULL ) / 10000000;
    return S_OK;
}

struct receipt_license
{
    char id[13], sku[5];
    UINT64 expiry;
    /* Optional first-party collection timestamps, joined only after the signed
     * receipt verified and this exact product/SKU was admitted to inventory. */
    INT64 acquired, start, end;
    BOOL has_acquired, has_start, has_end;
};

/* Apply optional collection metadata only to exact product/SKU rows already
 * proven by the verified signed receipt. Unmatched rows grant nothing. */
static HRESULT receipt_apply_collection( const struct store_collection_metadata *metadata, const char **ids,
                                         UINT32 count, struct receipt_license *licenses, UINT32 license_count )
{
    UINT32 i, j;
    if ( !metadata ) return S_OK;
    for ( i = 0; i < metadata->count; i++ )
    {
        const struct store_collection_item *item = &metadata->items[i];
        for ( j = 0; j < count && strcmp( ids[j], item->product ); j++ )
            ;
        if ( j == count ) continue;
        for ( j = 0; j < license_count; j++ )
            if ( !strcmp( licenses[j].id, item->product ) && !strcmp( licenses[j].sku, item->sku ) )
                break;
        if ( j == license_count ) continue;
        licenses[j].acquired = item->acquired;
        licenses[j].start = item->start;
        licenses[j].end = item->end;
        licenses[j].has_acquired = item->has_acquired;
        licenses[j].has_start = item->has_start;
        licenses[j].has_end = item->has_end;
    }
    return S_OK;
}

static HRESULT receipt_inventory( IJsonObject *claim, const char **ids, UINT32 count, struct receipt_license *licenses,
                                  UINT32 *license_count, UINT64 *expiry )
{
    IJsonArray *array = NULL;
    UINT32 length, i, j;
    double version;
    HRESULT hr = E_UNEXPECTED;
    if ( FAILED( receipt_get_number( claim, L"tokenVersion", &version ) ) || version != 1 ||
         FAILED( receipt_get_array( claim, L"licensableProducts", &array ) ) ||
         FAILED( receipt_array_size( array, &length ) ) || length > 512 )
        goto done;
    for ( i = 0; i < length; i++ )
    {
        IJsonObject *row = NULL;
        char *product = NULL, *sku = NULL, *date = NULL;
        UINT64 until;
        hr = E_UNEXPECTED;
        if ( FAILED( ( array )->GetObjectAt( i, &row ) ) ) goto done;
        product = receipt_string( row, L"productId", 12 );
        sku = receipt_string( row, L"skuId", 4 );
        date = receipt_string( row, L"endDate", 64 );
        hr = E_UNEXPECTED;
        if ( product && entitled_id( product ) && entitled_sku_id( sku ) && date &&
             SUCCEEDED( receipt_date( date, &until ) ) )
        {
            for ( j = 0; j < count && strcmp( ids[j], product ); j++ )
                ;
            /* Never expose an unrelated product from a broader receipt. */
            if ( j == count || until <= ( UINT64 )time( NULL ) )
                hr = S_OK;
            else
            {
                for ( j = 0; j < *license_count; j++ )
                    if ( !strcmp( licenses[j].id, product ) && !strcmp( licenses[j].sku, sku ) ) break;
                if ( j < *license_count )
                {
                    if ( until < licenses[j].expiry ) licenses[j].expiry = until;
                    hr = S_OK;
                }
                else if ( *license_count < ENTITLED_MAX_PRODUCTS )
                {
                    memset( &licenses[*license_count], 0, sizeof( licenses[*license_count] ) );
                    memcpy( licenses[*license_count].id, product, 13 );
                    memcpy( licenses[*license_count].sku, sku, 5 );
                    licenses[( *license_count )++].expiry = until;
                    hr = S_OK;
                }
                if ( until < *expiry ) *expiry = until;
            }
        }
        free( product );
        free( sku );
        free( date );
        ( row )->Release();
        if ( FAILED( hr ) ) goto done;
    }
    hr = S_OK;
done:
    if ( array ) ( array )->Release();
    return hr;
}

static HRESULT receipt_metadata_parse( struct receipt_license *license, UINT32 kinds, const BYTE *bytes, SIZE_T size,
                                       xmlNodePtr root, BOOL skip_unlisted_sku = FALSE )
{
    IJsonObject *document = NULL, *product = NULL, *localized = NULL, *entry = NULL, *sku = NULL, *properties = NULL,
                *product_properties = NULL;
    IJsonArray *products = NULL, *locals = NULL, *skus = NULL;
    char *id = NULL, *type = NULL, *title = NULL, *lang = NULL, *sku_id = NULL, *offer = NULL;
    UINT32 kind = 0, count, i;
    boolean trial = FALSE;
    BOOL valid_sku_list = TRUE;
    xmlNodePtr node, sku_node;
    char kind_text[8], expiry_text[32], acquired_text[32], start_text[32];
    HRESULT hr = E_UNEXPECTED;
    if ( FAILED( receipt_json( bytes, size, &document ) ) ||
         FAILED( receipt_get_array( document, L"Products", &products ) ) ||
         FAILED( receipt_array_size( products, &count ) ) || count != 1 ||
         FAILED( ( products )->GetObjectAt( 0, &product ) ) )
        goto done;
    id = receipt_string( product, L"ProductId", 12 );
    type = receipt_string( product, L"ProductType", 32 );
    if ( !id || strcmp( id, license->id ) || !type ) goto done;
    if ( !strcmp( type, "Consumable" ) )
        kind = 1;
    else if ( !strcmp( type, "Durable" ) )
        kind = 2;
    else if ( !strcmp( type, "Game" ) )
        kind = 4;
    else if ( !strcmp( type, "Pass" ) )
        kind = 8;
    else if ( !strcmp( type, "UnmanagedConsumable" ) )
        kind = 16;
    /* Exact canonical DisplayCatalog add-on type projects to Durable. Unknown
     * or malformed types stay fail-closed and never become a product row. */
    else if ( !strcmp( type, "GameAddOn" ) )
        kind = 2;
    if ( !kind )
    {
        hr = E_NOTIMPL;
        goto done;
    }
    if ( !( kind & kinds ) )
    {
        hr = S_OK;
        goto done;
    }
    if ( SUCCEEDED( receipt_get_object( product, L"Properties", &product_properties ) ) )
        offer = receipt_string( product_properties, L"InAppOfferToken", 256 );
    if ( FAILED( receipt_get_array( product, L"LocalizedProperties", &locals ) ) ||
         FAILED( ( locals )->GetObjectAt( 0, &localized ) ) ||
         !( title = receipt_string( localized, L"ProductTitle", 1024 ) ) ||
         !( lang = receipt_string( localized, L"Language", 35 ) ) ||
         FAILED( receipt_get_array( product, L"DisplaySkuAvailabilities", &skus ) ) ||
         FAILED( receipt_array_size( skus, &count ) ) || count > 100 )
        goto done;
    for ( i = 0; i < count; i++ )
    {
        hr = E_UNEXPECTED;
        if ( FAILED( ( skus )->GetObjectAt( i, &entry ) ) ) goto done;
        if ( FAILED( receipt_get_object( entry, L"Sku", &sku ) ) ) goto done;
        sku_id = receipt_string( sku, L"SkuId", 4 );
        if ( !entitled_sku_id( sku_id ) ) valid_sku_list = FALSE;
        if ( sku_id && !strcmp( sku_id, license->sku ) ) break;
        free( sku_id );
        sku_id = NULL;
        ( sku )->Release();
        sku = NULL;
        ( entry )->Release();
        entry = NULL;
    }
    hr = E_UNEXPECTED;
    if ( i == count )
    {
        /* A public catalog may omit a SKU present in a signed receipt. A
         * targeted lookup may continue with another SKU, but grants nothing
         * for this row. A malformed catalog is still an error. */
        if ( skip_unlisted_sku && valid_sku_list ) hr = S_FALSE;
        goto done;
    }
    {
        if ( FAILED( receipt_get_object( sku, L"Properties", &properties ) ) ) goto done;
        /* Unknown trial state must not be advertised as a full SKU. */
        if ( FAILED( receipt_get_boolean( properties, L"IsTrial", &trial ) ) ) goto done;
    }
    snprintf( kind_text, sizeof( kind_text ), "%u", kind );
    for ( node = root->children; node; node = node->next )
    {
        char *previous = entitled_text( node, "StoreId" );
        BOOL match = previous && !strcmp( previous, id );
        free( previous );
        if ( match ) break;
    }
    if ( !node )
    {
        if ( !( node = xmlNewTextChild( root, NULL, BAD_CAST "Product", NULL ) ) )
        {
            hr = E_OUTOFMEMORY;
            goto done;
        }
        xmlNewTextChild( node, NULL, BAD_CAST "StoreId", BAD_CAST id );
        xmlNewTextChild( node, NULL, BAD_CAST "Title", BAD_CAST title );
        xmlNewTextChild( node, NULL, BAD_CAST "Description", BAD_CAST "" );
        xmlNewTextChild( node, NULL, BAD_CAST "Language", BAD_CAST lang );
        xmlNewTextChild( node, NULL, BAD_CAST "InAppOfferToken", BAD_CAST( offer ? offer : "" ) );
        xmlNewTextChild( node, NULL, BAD_CAST "ProductKind", BAD_CAST kind_text );
        xmlNewTextChild( node, NULL, BAD_CAST "HasDigitalDownload", BAD_CAST "false" );
        xmlNewTextChild( node, NULL, BAD_CAST "IsInUserCollection", BAD_CAST "true" );
    }
    /* A package exists only when public metadata advertises one. */
    {
        IJsonArray *packages = NULL;
        UINT32 packages_count = 0;
        if ( SUCCEEDED( receipt_get_array( properties, L"Packages", &packages ) ) )
        {
            receipt_array_size( packages, &packages_count );
            ( packages )->Release();
        }
        if ( packages_count ) xmlNodeSetContent( entitled_child( node, "HasDigitalDownload" ), BAD_CAST "true" );
    }
    sku_node = xmlNewTextChild( node, NULL, BAD_CAST "Sku", NULL );
    if ( !sku_node )
    {
        hr = E_OUTOFMEMORY;
        goto done;
    }
    xmlNewTextChild( sku_node, NULL, BAD_CAST "SkuId", BAD_CAST license->sku );
    xmlNewTextChild( sku_node, NULL, BAD_CAST "Title", BAD_CAST title );
    xmlNewTextChild( sku_node, NULL, BAD_CAST "Description", BAD_CAST "" );
    xmlNewTextChild( sku_node, NULL, BAD_CAST "Language", BAD_CAST lang );
    xmlNewTextChild( sku_node, NULL, BAD_CAST "IsTrial", BAD_CAST( trial ? "true" : "false" ) );
    xmlNewTextChild( sku_node, NULL, BAD_CAST "IsInUserCollection", BAD_CAST "true" );
    snprintf( expiry_text, sizeof( expiry_text ), "%llu",
              ( unsigned long long )( license->has_end ? ( UINT64 )license->end : license->expiry ) );
    xmlNewTextChild( sku_node, NULL, BAD_CAST "EndDate", BAD_CAST expiry_text );
    if ( license->has_acquired )
    {
        snprintf( acquired_text, sizeof( acquired_text ), "%lld", ( long long )license->acquired );
        xmlNewTextChild( sku_node, NULL, BAD_CAST "AcquiredDate", BAD_CAST acquired_text );
    }
    if ( license->has_start )
    {
        snprintf( start_text, sizeof( start_text ), "%lld", ( long long )license->start );
        xmlNewTextChild( sku_node, NULL, BAD_CAST "StartDate", BAD_CAST start_text );
    }
    hr = S_OK;
done:
    if ( document ) ( document )->Release();
    if ( product ) ( product )->Release();
    if ( localized ) ( localized )->Release();
    if ( entry ) ( entry )->Release();
    if ( sku ) ( sku )->Release();
    if ( properties ) ( properties )->Release();
    if ( product_properties ) ( product_properties )->Release();
    if ( products ) ( products )->Release();
    if ( locals ) ( locals )->Release();
    if ( skus ) ( skus )->Release();
    free( id );
    free( type );
    free( title );
    free( lang );
    free( sku_id );
    free( offer );
    return hr;
}

static HRESULT receipt_metadata_fetch( const char *id, const char *market, const char *language,
                                       BYTE **bytes, SIZE_T *size )
{
    WCHAR path[256];
    if ( swprintf( path, ARRAY_SIZE( path ), L"/v7.0/products?bigIds=%hs&market=%hs&languages=%hs", id,
                   market, language ) < 0 ) return E_UNEXPECTED;
    return receipt_public_get( L"displaycatalog.mp.microsoft.com", path, 4 * 1024 * 1024, bytes, size );
}

// One product document only, confined to this operation/market/language. Keep
// original SKU/error order for broad queries; changing products evicts before
// the next fetch. Targeted license queries project only their requested product.
static HRESULT receipt_metadata_rows( struct receipt_license *licenses, UINT32 license_count, UINT32 kinds,
                                      const char *market, const char *language, xmlNodePtr response_root,
                                      LONG *canceled, ULONGLONG deadline, const char *target_product = nullptr )
{
    BYTE *bytes = nullptr;
    SIZE_T size = 0;
    char previous[13]{};
    HRESULT hr = S_OK;
    for ( UINT32 i = 0; i < license_count; ++i )
    {
        if ( InterlockedCompareExchange( canceled, 0, 0 ) ) { hr = E_ABORT; break; }
        if ( GetTickCount64() >= deadline ) { hr = HRESULT_FROM_WIN32( ERROR_TIMEOUT ); break; }
        if ( target_product && strcmp( target_product, licenses[i].id ) ) continue;
        if ( strcmp( previous, licenses[i].id ) )
        {
            free( bytes ); bytes = nullptr; size = 0;
            hr = receipt_metadata_fetch( licenses[i].id, market, language, &bytes, &size );
            if ( SUCCEEDED( hr ) ) memcpy( previous, licenses[i].id, sizeof( previous ) );
        }
        if ( SUCCEEDED( hr ) )
            hr = receipt_metadata_parse( &licenses[i], kinds, bytes, size, response_root, target_product != nullptr );
        xodus_store_license_note( "store-entitled-metadata", hr );
        if ( FAILED( hr ) ) break;
        if ( hr == S_FALSE ) hr = S_OK;
    }
    free( bytes );
    return hr;
}

static HRESULT entitled_fetch( const char *request, LONG *canceled, struct entitled_snapshot **out,
                               BOOL include_collection_data = FALSE, const char *target_product = nullptr )
{
    xmlDocPtr doc = NULL, result = NULL;
    xmlNodePtr root, node, response_root;
    char *ids[ENTITLED_MAX_PRODUCTS] = { 0 }, *market = NULL, *language = NULL;
    struct receipt_license licenses[ENTITLED_MAX_PRODUCTS];
    receipt_certificate_cache certificate_cache = {};
    UINT32 count = 0, license_count = 0, i, j, batch;
    UINT64 kinds, expiry, inventory_expiry = UINT64_MAX, receipt_expiry = UINT64_MAX, proof_until = 0;
    ULONGLONG deadline = GetTickCount64() + 120000;
    char number[32];
    HRESULT hr = E_UNEXPECTED, com = CoInitializeEx( NULL, COINIT_MULTITHREADED );
    *out = NULL;
    /* Targeted callers must retain the signed SKU end date; collection joins
     * belong to broad queries and may replace that projected field. */
    if ( target_product && ( include_collection_data || !entitled_id( target_product ) ) ) goto done;
    doc = xmlReadMemory( request, strlen( request ), NULL, NULL, XML_PARSE_NONET );
    if ( !doc ) goto done;
    root = xmlDocGetRootElement( doc );
    ids[count++] = entitled_text( root, "ParentProductId" );
    for ( node = root->children; node; node = node->next )
        if ( node->type == XML_ELEMENT_NODE && !strcmp( ( char * )node->name, "ProductId" ) )
        {
            if ( count == ENTITLED_MAX_PRODUCTS ) goto done;
            ids[count++] = ( char * )xmlNodeGetContent( node );
        }
    for ( i = 0; i < count; i++ )
        if ( !entitled_id( ids[i] ) ) goto done;
    if ( target_product )
    {
        for ( i = 0; i < count && strcmp( target_product, ids[i] ); ++i ) {}
        if ( i == count ) goto done;
    }
    market = entitled_text( root, "Market" );
    language = entitled_text( root, "Language" );
    if ( !market || strlen( market ) != 2 || !language || strlen( language ) > 35 ||
         FAILED( entitled_uint( root, "ProductKinds", &kinds ) ) )
        goto done;
    for ( i = 0; market[i]; i++ )
        if ( market[i] < 'A' || market[i] > 'Z' ) goto done;
    for ( i = 0; language[i]; i++ )
        if ( !( ( language[i] >= 'A' && language[i] <= 'Z' ) || ( language[i] >= 'a' && language[i] <= 'z' ) ||
                ( language[i] >= '0' && language[i] <= '9' ) || language[i] == '-' ) )
            goto done;
    for ( batch = 0; batch < count; batch += 64 )
    {
        BYTE random[32];
        char nonce[65], *body = NULL, *jwt = NULL;
        IJsonObject *claim = NULL;
        UINT64 token_expiry = 0;
        struct store_collection_metadata collection = {};
        if ( InterlockedCompareExchange( canceled, 0, 0 ) )
        {
            hr = E_ABORT;
            goto done;
        }
        if ( GetTickCount64() >= deadline )
        {
            hr = HRESULT_FROM_WIN32( ERROR_TIMEOUT );
            goto done;
        }
        if ( BCryptGenRandom( NULL, random, sizeof( random ), BCRYPT_USE_SYSTEM_PREFERRED_RNG ) )
        {
            hr = E_FAIL;
            goto done;
        }
        for ( j = 0; j < 32; j++ )
            sprintf( nonce + j * 2, "%02x", random[j] );
        hr = xodus_store_license_body( ( const char ** )&ids[batch], std::min<UINT32>( 64, count - batch ), nonce,
                                       &body, include_collection_data );
        if ( SUCCEEDED( hr ) )
        {
            if ( include_collection_data )
                hr = xodus_store_license_xml( body, strlen( body ), &jwt, canceled, deadline, &collection );
            else
                hr = xodus_store_license_xml( body, strlen( body ), &jwt, canceled, deadline );
        }
        free( body );
        if ( SUCCEEDED( hr ) && InterlockedCompareExchange( canceled, 0, 0 ) ) hr = E_ABORT;
        if ( SUCCEEDED( hr ) ) hr = receipt_load( jwt, nonce, &claim, &token_expiry, &certificate_cache );
        xodus_store_license_note( "store-entitled-receipt", hr );
        if ( jwt )
        {
            SecureZeroMemory( jwt, strlen( jwt ) );
            free( jwt );
        }
        if ( SUCCEEDED( hr ) )
        {
            receipt_expiry = std::min( receipt_expiry, token_expiry );
            hr = receipt_inventory( claim, ( const char ** )ids, count, licenses, &license_count, &inventory_expiry );
            if ( SUCCEEDED( hr ) && include_collection_data )
                hr = receipt_apply_collection( &collection, ( const char ** )ids, count, licenses, license_count );
            xodus_store_license_note( "store-entitled-inventory", hr );
        }
        if ( claim ) ( claim )->Release();
        if ( FAILED( hr ) ) goto done;
    }
    if ( !( result = xmlNewDoc( BAD_CAST "1.0" ) ) )
    {
        hr = E_OUTOFMEMORY;
        goto done;
    }
    if ( !( response_root = xmlNewNode( NULL, BAD_CAST "Response" ) ) )
    {
        hr = E_OUTOFMEMORY;
        goto done;
    }
    xmlDocSetRootElement( result, response_root );
    xmlNewTextChild( response_root, NULL, BAD_CAST "HResult", BAD_CAST "0" );
    hr = receipt_metadata_rows( licenses, license_count, kinds, market, language, response_root, canceled, deadline,
                                target_product );
    if ( FAILED( hr ) ) goto done;
    /* Preview/acquisition still clamp to the selected signed SKU's end date,
     * without letting an unrelated inventory row expire that product. */
    proof_until = target_product ? receipt_expiry : std::min( receipt_expiry, inventory_expiry );
    expiry = proof_until;
    if ( expiry > ( UINT64 )time( NULL ) + 60 ) expiry = ( UINT64 )time( NULL ) + 60;
    snprintf( number, sizeof( number ), "%llu", ( unsigned long long )expiry );
    xmlNewTextChild( response_root, NULL, BAD_CAST "ValidUntil", BAD_CAST number );
    {
        xmlChar *bytes;
        int size;
        xmlDocDumpMemory( result, &bytes, &size );
        if ( !bytes )
        {
            hr = E_OUTOFMEMORY;
            goto done;
        }
        hr = size <= 60000 ? entitled_parse( ( char * )bytes, size, out )
                           : HRESULT_FROM_WIN32( ERROR_INSUFFICIENT_BUFFER );
        if ( SUCCEEDED( hr ) ) ( *out )->proof_until = proof_until;
        xmlFree( bytes );
    }
done:
    for ( i = 0; i < count; i++ )
        free( ids[i] );
    free( certificate_cache.der );
    free( market );
    free( language );
    if ( doc ) xmlFreeDoc( doc );
    if ( result ) xmlFreeDoc( result );
    if ( SUCCEEDED( com ) ) CoUninitialize();
    return hr;
}

static HRESULT entitled_fetch_for_product( const char *request, LONG *canceled, struct entitled_snapshot **out,
                                          const char *store_id )
{
    return entitled_fetch( request, canceled, out, FALSE, store_id );
}
