/*
 * Xbox Game runtime Library
 *  GDK Component: System API -> XStore
 *
 * Copyright 2026 Olivia Ryan
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <libxml/parser.h>
#include <libxml/tree.h>
#include "XStore.h"
#include "XPackage.h"
#include "../Runtime/Configuration.h"
#include "../Runtime/DlcDiagnostics.h"
#include "Store/Bridge.h"
#include <mutex>

static const char *GetStoreProductId();
#include "Store/Entitled.h"
#include "Store/Catalog.h"
#include "Store/AssociatedProducts.h"
#include "Store/PackageLicense.h"
#include "Store/CanAcquireLicense.h"
#include "Store/AddonLicense.h"
#include "Store/StoreContext.h"
#include "Store/StoreContextLicense.h"

HRESULT WINAPI XStoreImpl::XStoreCreateContext( const XUserHandle user, XStoreContextHandle *storeContextHandle )
{
    HRESULT hr = entitled_store_create( user, storeContextHandle );
    NEXUS_STORE_META( 20, hr, ( user ? 1 : 0 ) | ( storeContextHandle ? 2 : 0 ), NULL );
    return hr;
}

void WINAPI XStoreImpl::XStoreCloseContextHandle( XStoreContextHandle storeContextHandle )
{
    entitled_store_close( storeContextHandle );
}

HRESULT WINAPI XStoreImpl::XStoreQueryAssociatedProductsAsync( const XStoreContextHandle storeContextHandle,
                                                               XStoreProductKind productKinds,
                                                               UINT32 maxItemsToRetrievePerPage, XAsyncBlock *async )
{
    HRESULT hr = associated_begin( storeContextHandle, NULL, static_cast<UINT32>( productKinds ),
                                   maxItemsToRetrievePerPage, async, &associated_identity );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_ASSOCIATED_BEGIN, hr, 0 );
    NEXUS_STORE_META( 32, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryAssociatedProductsResult( XAsyncBlock *async,
                                                                XStoreProductQueryHandle *productQueryHandle )
{
    HRESULT hr = catalog_result( async, productQueryHandle, &associated_identity );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_ASSOCIATED_RESULT, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryProductsAsync( const XStoreContextHandle storeContextHandle,
                                                     XStoreProductKind productKinds, const char **storeIds,
                                                     SIZE_T storeIdsCount, const char **actionFilters,
                                                     SIZE_T actionFiltersCount, XAsyncBlock *async )
{
    HRESULT hr = catalog_begin( storeContextHandle, static_cast<UINT32>( productKinds ), storeIds,
                                storeIdsCount, actionFilters, actionFiltersCount, async );
    NEXUS_STORE_META( 33, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryProductsResult( XAsyncBlock *async, XStoreProductQueryHandle *productQueryHandle )
{
    return catalog_result( async, productQueryHandle );
}

HRESULT WINAPI XStoreImpl::XStoreQueryEntitledProductsAsync( const XStoreContextHandle storeContextHandle,
                                                             XStoreProductKind productKinds,
                                                             UINT32 maxItemsToRetrievePerPage, XAsyncBlock *async )
{
    return entitled_begin( storeContextHandle, static_cast<UINT32>( productKinds ), maxItemsToRetrievePerPage, async,
                           FALSE, FALSE, nullptr, TRUE );
}

HRESULT WINAPI XStoreImpl::XStoreQueryEntitledProductsResult( XAsyncBlock *async,
                                                              XStoreProductQueryHandle *productQueryHandle )
{
    return entitled_result( async, productQueryHandle, FALSE );
}

HRESULT WINAPI XStoreImpl::XStoreQueryProductForCurrentGameAsync( const XStoreContextHandle storeContextHandle,
                                                                  XAsyncBlock *async )
{
    HRESULT hr = entitled_begin( storeContextHandle, static_cast<UINT32>( XStoreProductKind::Game ), 1, async, FALSE,
                                 TRUE, nullptr, TRUE );
    NEXUS_STORE_META( 31, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryProductForCurrentGameResult( XAsyncBlock *async,
                                                                   XStoreProductQueryHandle *productQueryHandle )
{
    return entitled_result( async, productQueryHandle, FALSE );
}

HRESULT WINAPI XStoreImpl::XStoreQueryProductForPackageAsync( const XStoreContextHandle storeContextHandle,
                                                              XStoreProductKind productKinds,
                                                              const char *packageIdentifier, XAsyncBlock *async )
{
    return catalog_package_begin( storeContextHandle, static_cast<UINT32>( productKinds ), packageIdentifier, async );
}

HRESULT WINAPI XStoreImpl::XStoreQueryProductForPackageResult( XAsyncBlock *async,
                                                               XStoreProductQueryHandle *productQueryHandle )
{
    return catalog_result( async, productQueryHandle, &catalog_package_identity );
}

HRESULT WINAPI XStoreImpl::XStoreEnumerateProductsQuery( const XStoreProductQueryHandle productQueryHandle,
                                                         void *context, XStoreProductQueryCallback *callback )
{
    return entitled_enumerate( productQueryHandle, context, callback );
}

BOOLEAN WINAPI XStoreImpl::XStoreProductsQueryHasMorePages( const XStoreProductQueryHandle productQueryHandle )
{
    return entitled_has_more( productQueryHandle );
}

HRESULT WINAPI XStoreImpl::XStoreProductsQueryNextPageAsync( const XStoreProductQueryHandle productQueryHandle,
                                                             XAsyncBlock *async )
{
    return entitled_next( productQueryHandle, async );
}

HRESULT WINAPI XStoreImpl::XStoreProductsQueryNextPageResult( XAsyncBlock *async,
                                                              XStoreProductQueryHandle *productQueryHandle )
{
    return entitled_result( async, productQueryHandle, TRUE );
}

void WINAPI XStoreImpl::XStoreCloseProductsQueryHandle( XStoreProductQueryHandle productQueryHandle )
{
    entitled_page_close( productQueryHandle );
}

HRESULT WINAPI XStoreImpl::XStoreAcquireLicenseForPackageAsync( const XStoreProductQueryHandle productQueryHandle,
                                                                const char *packageIdentifier, XAsyncBlock *async )
{
    HRESULT hr = package_license_begin( ( XStoreContextHandle )productQueryHandle, packageIdentifier, async );
    xodus_store_license_note( "store-package-license-begin", hr );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_ACQUIRE_BEGIN, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreAcquireLicenseForPackageResult( XAsyncBlock *async,
                                                                 XStoreLicenseHandle *storeLicenseHandle )
{
    HRESULT hr = package_license_result( async, storeLicenseHandle );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_ACQUIRE_RESULT, hr, 0 );
    return hr;
}

BOOLEAN WINAPI XStoreImpl::XStoreIsLicenseValid( const XStoreLicenseHandle storeLicenseHandle )
{
    return package_license_valid( storeLicenseHandle );
}

void WINAPI XStoreImpl::XStoreCloseLicenseHandle( XStoreLicenseHandle storeLicenseHandle )
{
    package_license_close( storeLicenseHandle );
}

HRESULT WINAPI XStoreImpl::XStoreCanAcquireLicenseForStoreIdAsync( const XStoreContextHandle storeContextHandle,
                                                                   const char *storeProductId, XAsyncBlock *async )
{
    HRESULT hr = can_acquire_begin( storeContextHandle, storeProductId, async, &can_acquire_store_identity );
    xodus_store_license_note( "store-can-acquire-store-begin", hr );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_CAN_ACQUIRE_STORE_BEGIN, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreCanAcquireLicenseForStoreIdResult(
    XAsyncBlock *async, XStoreCanAcquireLicenseResult *storeCanAcquireLicense )
{
    HRESULT hr = can_acquire_result( async, storeCanAcquireLicense, &can_acquire_store_identity );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_CAN_ACQUIRE_STORE_RESULT, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreCanAcquireLicenseForPackageAsync( const XStoreContextHandle storeContextHandle,
                                                                   const char *packageIdentifier, XAsyncBlock *async )
{
    HRESULT hr = can_acquire_package_begin( storeContextHandle, packageIdentifier, async );
    xodus_store_license_note( "store-can-acquire-package-begin", hr );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_CAN_ACQUIRE_PACKAGE_BEGIN, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreCanAcquireLicenseForPackageResult(
    XAsyncBlock *async, XStoreCanAcquireLicenseResult *storeCanAcquireLicense )
{
    HRESULT hr = can_acquire_result( async, storeCanAcquireLicense, &can_acquire_package_identity );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_CAN_ACQUIRE_PACKAGE_RESULT, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryGameLicenseAsync( const XStoreContextHandle store, XAsyncBlock *async )
{
    return entitled_begin( store, static_cast<UINT32>( XStoreProductKind::Game ), ENTITLED_MAX_PRODUCTS, async, TRUE );
}
HRESULT WINAPI XStoreImpl::XStoreQueryGameLicenseResult( XAsyncBlock *async, XStoreGameLicense *license )
{
    if ( !async || !license ) return E_INVALIDARG;
    *license = {};
    IXThreadingImpl *threading = nullptr;
    auto hr =
        QueryApiImpl( CLSID_XThreadingImpl, __uuidof( IXThreadingImpl ), reinterpret_cast<void **>( &threading ) );
    if ( FAILED( hr ) ) return hr;
    hr = threading->XAsyncGetResult( async, &entitled_game_identity, sizeof( *license ), license, nullptr );
    threading->Release();
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryAddOnLicensesAsync( const XStoreContextHandle storeContextHandle,
                                                          XAsyncBlock *async )
{
    HRESULT hr = addon_license_begin( storeContextHandle, async );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_ADDON_BEGIN, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryAddOnLicensesResultCount( XAsyncBlock *async, UINT32 *count )
{
    HRESULT hr = addon_license_count( async, count );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_ADDON_COUNT, hr, SUCCEEDED( hr ) && count ? *count : 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryAddOnLicensesResult( XAsyncBlock *async, UINT32 count,
                                                           XStoreAddonLicense *addOnLicenses )
{
    HRESULT hr = addon_license_result( async, count, addOnLicenses );
    nexus_dlc_diagnostic( NEXUS_DLC_STAGE_ADDON_RESULT, hr, 0 );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryConsumableBalanceRemainingAsync( const XStoreContextHandle storeContextHandle,
                                                                       const char *storeProductId, XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreQueryConsumableBalanceRemainingResult( XAsyncBlock *async,
                                                                        XStoreConsumableResult *consumableResult )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreReportConsumableFulfillmentAsync( const XStoreContextHandle storeContextHandle,
                                                                   const char *storeProductId, UINT32 quantity,
                                                                   GUID trackingId, XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreReportConsumableFulfillmentResult( XAsyncBlock *async,
                                                                    XStoreConsumableResult *consumableResult )
{
    ( void )0;
    return E_NOTIMPL;
}

struct user_store_id_context
{
    LONG refs, canceled, started, terminal;
    XStoreContextHandle store_context;
    UINT64 store_serial;
    char *request, *key;
    SIZE_T size;
    IXThreadingImpl *threading;
    XAsyncBlock *async;
};
static const char user_store_id_identity{};

static void user_store_id_release( struct user_store_id_context *context )
{
    if ( InterlockedDecrement( &context->refs ) ) return;
    if ( context->key )
    {
        SecureZeroMemory( context->key, context->size ? context->size : strlen( context->key ) );
        free( context->key );
    }
    if ( context->request )
    {
        SecureZeroMemory( context->request, strlen( context->request ) );
        free( context->request );
    }
    if ( context->threading ) ( context->threading )->Release();
    free( context );
}

static void user_store_id_complete( struct user_store_id_context *context, XAsyncBlock *async, HRESULT hr, SIZE_T size )
{
    if ( !InterlockedCompareExchange( &context->terminal, 1, 0 ) )
        ( context->threading )->XAsyncComplete( async, hr, size );
}

static BOOL user_store_id_context_valid( struct user_store_id_context *context )
{
    UINT64 xuid, serial;
    return SUCCEEDED( entitled_store_identity( context->store_context, &xuid, &serial ) ) &&
           serial == context->store_serial;
}

static DWORD WINAPI user_store_id_worker( void *arg )
{
    auto *context = static_cast<user_store_id_context *>( arg );
    char *key = NULL;
    HRESULT hr = E_ABORT;
    if ( !InterlockedCompareExchange( &context->canceled, 0, 0 ) )
        hr = xodus_user_store_id_xml( context->request, strlen( context->request ), &key, &context->canceled, 0 );
    if ( SUCCEEDED( hr ) && !user_store_id_context_valid( context ) ) hr = E_INVALIDARG;
    if ( InterlockedCompareExchange( &context->canceled, 0, 0 ) ) hr = E_ABORT;
    if ( SUCCEEDED( hr ) && key )
    {
        context->key = key;
        context->size = strlen( key ) + 1;
        key = NULL;
    }
    else if ( key )
    {
        SecureZeroMemory( key, strlen( key ) );
        free( key );
    }
    user_store_id_complete( context, context->async, hr, SUCCEEDED( hr ) ? context->size : 0 );
    user_store_id_release( context );
    return 0;
}

static HRESULT WINAPI user_store_id_provider( XAsyncOp op, const XAsyncProviderData *data )
{
    user_store_id_context *context = static_cast<user_store_id_context *>( data->context );
    HANDLE worker;
    HRESULT hr;

    switch ( op )
    {
    case XAsyncOp::Begin:
        return ( context->threading )->XAsyncSchedule( data->async, 0 );
    case XAsyncOp::DoWork:
        if ( InterlockedCompareExchange( &context->started, 1, 0 ) ) return E_PENDING;
        if ( InterlockedCompareExchange( &context->canceled, 0, 0 ) ) return E_ABORT;
        context->async = data->async;
        InterlockedIncrement( &context->refs );
        if ( !( worker = CreateThread( NULL, 0, user_store_id_worker, context, 0, NULL ) ) )
        {
            hr = HRESULT_FROM_WIN32( GetLastError() );
            user_store_id_release( context );
            return hr;
        }
        CloseHandle( worker );
        return E_PENDING;
    case XAsyncOp::GetResult:
        if ( !user_store_id_context_valid( context ) ) return E_INVALIDARG;
        if ( !context->key || !context->size ) return E_UNEXPECTED;
        if ( !data->buffer || data->bufferSize < context->size )
            return HRESULT_FROM_WIN32( ERROR_INSUFFICIENT_BUFFER );
        memcpy( data->buffer, context->key, context->size );
        return S_OK;
    case XAsyncOp::Cancel:
        InterlockedExchange( &context->canceled, 1 );
        user_store_id_complete( context, data->async, E_ABORT, 0 );
        return S_OK;
    case XAsyncOp::Cleanup:
        user_store_id_release( context );
        return S_OK;
    default:
        return E_NOTIMPL;
    }
}

static HRESULT user_store_id_begin( const XStoreContextHandle storeContextHandle, const char *keyType,
                                    const char *serviceTicket, const char *publisherUserId, XAsyncBlock *async )
{
    struct user_store_id_context *context;
    UINT64 xuid, serial;
    HRESULT hr;

    if ( !async || !serviceTicket || !*serviceTicket || strlen( serviceTicket ) > 32768 ||
         ( publisherUserId && strlen( publisherUserId ) > 512 ) )
        return E_INVALIDARG;
    if ( FAILED( hr = entitled_store_identity( storeContextHandle, &xuid, &serial ) ) ) return hr;
    if ( !( context = static_cast<std::remove_reference_t<decltype( context )>>( calloc( 1, sizeof( *context ) ) ) ) )
        return E_OUTOFMEMORY;
    context->refs = 1;
    context->store_context = storeContextHandle;
    context->store_serial = serial;
    hr = xodus_user_store_id_body( keyType, serviceTicket, publisherUserId, &context->request );
    if ( FAILED( hr ) )
    {
        user_store_id_release( context );
        return hr;
    }
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&context->threading ) ) )
    {
        user_store_id_release( context );
        return hr;
    }
    hr = ( context->threading )
             ->XAsyncBegin( async, context, &user_store_id_identity, "XStoreGetUserStoreIdAsync",
                            user_store_id_provider );
    if ( FAILED( hr ) ) user_store_id_release( context );
    return hr;
}

static HRESULT user_store_id_result_size( XAsyncBlock *async, SIZE_T *size )
{
    IXThreadingImpl *threading;
    HRESULT hr;
    if ( !async || !size ) return E_INVALIDARG;
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) return hr;
    hr = ( threading )->XAsyncGetResultSize( async, size );
    ( threading )->Release();
    return hr;
}

static HRESULT user_store_id_result( XAsyncBlock *async, SIZE_T size, char *result )
{
    IXThreadingImpl *threading;
    HRESULT hr;
    if ( !async || !result ) return E_INVALIDARG;
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) return hr;
    hr = ( threading )->XAsyncGetResult( async, &user_store_id_identity, size, result, NULL );
    ( threading )->Release();
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreGetUserCollectionsIdAsync( const XStoreContextHandle storeContextHandle,
                                                            const char *serviceTicket, const char *publisherUserId,
                                                            XAsyncBlock *async )
{
    HRESULT hr = user_store_id_begin( storeContextHandle, "Collections", serviceTicket, publisherUserId, async );
    NEXUS_STORE_META( 21, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreGetUserCollectionsIdResultSize( XAsyncBlock *async, SIZE_T *size )
{
    HRESULT hr = user_store_id_result_size( async, size );
    NEXUS_STORE_META( 22, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreGetUserCollectionsIdResult( XAsyncBlock *async, SIZE_T size, char *result )
{
    HRESULT hr = user_store_id_result( async, size, result );
    NEXUS_STORE_META( 23, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreGetUserPurchaseIdAsync( const XStoreContextHandle storeContextHandle,
                                                         const char *serviceTicket, const char *publisherUserId,
                                                         XAsyncBlock *async )
{
    HRESULT hr = user_store_id_begin( storeContextHandle, "Purchase", serviceTicket, publisherUserId, async );
    NEXUS_STORE_META( 24, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreGetUserPurchaseIdResultSize( XAsyncBlock *async, SIZE_T *size )
{
    HRESULT hr = user_store_id_result_size( async, size );
    NEXUS_STORE_META( 25, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreGetUserPurchaseIdResult( XAsyncBlock *async, SIZE_T size, char *result )
{
    HRESULT hr = user_store_id_result( async, size, result );
    NEXUS_STORE_META( 26, hr, 0, NULL );
    return hr;
}

struct store_license_context
{
    char *request, *token;
    SIZE_T size;
};
static const char store_license_identity{};

static HRESULT WINAPI store_license_provider( XAsyncOp op, const XAsyncProviderData *data )
{
    store_license_context *context = static_cast<store_license_context *>( data->context );
    IXThreadingImpl *threading;
    HRESULT hr;

    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) return hr;
    switch ( op )
    {
    case XAsyncOp::Begin:
        hr = ( threading )->XAsyncSchedule( data->async, 0 );
        break;
    case XAsyncOp::DoWork:
        hr = xodus_store_license_xml( context->request, strlen( context->request ), &context->token );
        if ( SUCCEEDED( hr ) ) context->size = strlen( context->token ) + 1;
        /* Completion may synchronously consume/free context. */
        ( threading )->XAsyncComplete( data->async, hr, SUCCEEDED( hr ) ? context->size : 0 );
        hr = S_OK;
        break;
    case XAsyncOp::GetResult:
        if ( !data->buffer || data->bufferSize < context->size )
            hr = HRESULT_FROM_WIN32( ERROR_INSUFFICIENT_BUFFER );
        else
        {
            memcpy( data->buffer, context->token, context->size );
            hr = S_OK;
        }
        break;
    case XAsyncOp::Cleanup:
        if ( context->token )
        {
            SecureZeroMemory( context->token, context->size );
            free( context->token );
        }
        free( context->request );
        free( context );
        hr = S_OK;
        break;
    case XAsyncOp::Cancel:
        hr = S_OK;
        break;
    default:
        hr = E_NOTIMPL;
    }
    ( threading )->Release();
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryLicenseTokenAsync( const XStoreContextHandle storeContextHandle,
                                                         const char **productIds, SIZE_T productIdsCount,
                                                         const char *customDeveloperString, XAsyncBlock *async )
{
    struct store_license_context *context;
    IXThreadingImpl *threading;
    HRESULT hr;
    SIZE_T i;

    ( void )0;
    if ( !storeContextHandle || !async || !productIds || !productIdsCount || productIdsCount > 64 ||
         !customDeveloperString || !*customDeveloperString )
        return E_INVALIDARG;
    UINT64 xuid;
    if ( FAILED( hr = entitled_store_user( storeContextHandle, &xuid ) ) ) return hr;
    for ( i = 0; i < productIdsCount; i++ )
        if ( !productIds[i] || !*productIds[i] ) return E_INVALIDARG;
    if ( !( context = static_cast<std::remove_reference_t<decltype( context )>>( calloc( 1, sizeof( *context ) ) ) ) )
        return E_OUTOFMEMORY;
    hr = xodus_store_license_body( productIds, productIdsCount, customDeveloperString, &context->request, FALSE );
    if ( FAILED( hr ) ) goto error;
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) goto error;
    hr = ( threading )
             ->XAsyncBegin( async, context, &store_license_identity, "XStoreQueryLicenseTokenAsync",
                            store_license_provider );
    xodus_store_license_note( "store-license-begin", hr );
    ( threading )->Release();
    if ( SUCCEEDED( hr ) ) return hr;
error:
    free( context->request );
    free( context );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryLicenseTokenResultSize( XAsyncBlock *async, SIZE_T *size )
{
    IXThreadingImpl *threading;
    HRESULT hr;
    if ( !async || !size ) return E_INVALIDARG;
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) return hr;
    hr = ( threading )->XAsyncGetResultSize( async, size );
    xodus_store_license_note( "store-license-size", hr );
    ( threading )->Release();
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryLicenseTokenResult( XAsyncBlock *async, SIZE_T size, char *result )
{
    IXThreadingImpl *threading;
    HRESULT hr;
    if ( !async || !result ) return E_INVALIDARG;
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) return hr;
    hr = ( threading )->XAsyncGetResult( async, &store_license_identity, size, result, NULL );
    xodus_store_license_note( "store-license-result", hr );
    ( threading )->Release();
    return hr;
}

HRESULT WINAPI XStoreImpl::__PADDING__()
{
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::__PADDING_2__()
{
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::__PADDING_3__()
{
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowPurchaseUIAsync( const XStoreContextHandle storeContextHandle,
                                                      const char *productId, const char *name,
                                                      const char *extendedJsonData, XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowPurchaseUIResult( XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowRateAndReviewUIAsync( const XStoreContextHandle storeContextHandle,
                                                           XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowRateAndReviewUIResult( XAsyncBlock *async, XStoreRateAndReviewResult *result )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowRedeemTokenUIAsync( const XStoreContextHandle storeContextHandle,
                                                         const char *token, const char **allowedStoreIds,
                                                         SIZE_T allowedStoreIdsCount, BOOLEAN disallowCsvRedemption,
                                                         XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowRedeemTokenUIResult( XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

static const char store_updates_identity[] = "XStorePackageUpdates";

struct store_updates_context
{
    LONG refs;
    char request[256];
    BOOL package_found;
    IXThreadingImpl *threading;
    XAsyncBlock *async;
};

static void store_updates_release( struct store_updates_context *context )
{
    if ( !InterlockedDecrement( &context->refs ) )
    {
        ( context->threading )->Release();
        free( context );
    }
}

static BOOLEAN WINAPI store_updates_package( void *arg, const XPackageDetails *details )
{
    store_updates_context *context = static_cast<store_updates_context *>( arg );
    SIZE_T i;
    if ( !details->storeId || strlen( details->storeId ) != 12 || context->package_found ) return FALSE;
    for ( i = 0; i < 12; ++i )
        if ( !( ( details->storeId[i] >= 'A' && details->storeId[i] <= 'Z' ) ||
                ( details->storeId[i] >= 'a' && details->storeId[i] <= 'z' ) ||
                ( details->storeId[i] >= '0' && details->storeId[i] <= '9' ) ) )
            return FALSE;
    snprintf( context->request, sizeof( context->request ),
              "<Request><ProductId>%s</ProductId><InstalledVersion>%u.%u.%u.%u</InstalledVersion></Request>",
              details->storeId, details->version.major, details->version.minor, details->version.build,
              details->version.revision );
    context->package_found = TRUE;
    return FALSE; /* One installed package is exposed by this runtime. */
}

static xmlNodePtr store_updates_child( xmlNodePtr root, const char *name )
{
    xmlNodePtr child;
    for ( child = root ? root->children : NULL; child; child = child->next )
        if ( child->type == XML_ELEMENT_NODE && !strcmp( ( char * )child->name, name ) ) return child;
    return NULL;
}

static HRESULT store_updates_response( const char *response, UINT16 size )
{
    xmlDocPtr document;
    xmlNodePtr root;
    xmlChar *value;
    char *end;
    HRESULT hr = E_FAIL;
    if ( !( document = xmlReadMemory( response, size, NULL, NULL,
                                      XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING ) ) )
        return E_FAIL;
    root = xmlDocGetRootElement( document );
    if ( !( value = xmlNodeGetContent( store_updates_child( root, "HResult" ) ) ) ) goto done;
    hr = strtoul( ( char * )value, &end, 10 );
    if ( end == ( char * )value || *end ) hr = E_FAIL;
    xmlFree( value );
    if ( FAILED( hr ) ) goto done;
    hr = E_FAIL;
    if ( !( value = xmlNodeGetContent( store_updates_child( root, "Checked" ) ) ) ) goto done;
    if ( strcmp( ( char * )value, "true" ) )
    {
        xmlFree( value );
        goto done;
    }
    xmlFree( value );
    if ( !( value = xmlNodeGetContent( store_updates_child( root, "Count" ) ) ) ) goto done;
    if ( !strcmp( ( char * )value, "0" ) ) hr = S_OK;
    xmlFree( value );
done:
    xmlFreeDoc( document );
    return hr;
}

static DWORD WINAPI XStorePackageUpdatesWorker( void *arg )
{
    store_updates_context *context = static_cast<store_updates_context *>( arg );
    IXThreadingImpl *threading = context->threading;
    XAsyncBlock *async = context->async;
    char *response = NULL;
    UINT16 size = 0;
    HRESULT hr = xodus_store_package_updates_xml( context->request, strlen( context->request ), &response, &size );
    if ( SUCCEEDED( hr ) ) hr = response && size ? store_updates_response( response, size ) : E_FAIL;
    free( response );
    ( void )0;
    store_updates_release( context );
    /* Completion can synchronously clean context: do not touch it afterward. */
    ( threading )->XAsyncComplete( async, hr, 0 );
    ( threading )->Release();
    return 0;
}

static HRESULT WINAPI store_updates_provider( XAsyncOp op, const XAsyncProviderData *data )
{
    store_updates_context *context = static_cast<store_updates_context *>( data->context );
    HANDLE worker;
    switch ( op )
    {
    case XAsyncOp::Begin:
        return ( context->threading )->XAsyncSchedule( data->async, 0 );
    case XAsyncOp::DoWork:
        context->async = data->async;
        InterlockedIncrement( &context->refs );
        ( context->threading )->AddRef();
        if ( !( worker = CreateThread( NULL, 0, XStorePackageUpdatesWorker, context, 0, NULL ) ) )
        {
            HRESULT hr = HRESULT_FROM_WIN32( GetLastError() );
            ( context->threading )->Release();
            store_updates_release( context );
            return hr;
        }
        CloseHandle( worker );
        return E_PENDING;
    case XAsyncOp::Cleanup:
        store_updates_release( context );
        break;
    default:
        break;
    }
    return S_OK;
}

HRESULT WINAPI XStoreImpl::XStoreQueryGameAndDlcPackageUpdatesAsync( const XStoreContextHandle storeContextHandle,
                                                                     XAsyncBlock *async )
{
    struct store_updates_context *context;
    IXPackageImpl *package;
    HRESULT hr;
    ( void )0;
    if ( !storeContextHandle || !async ) return E_INVALIDARG;
    if ( !( context = static_cast<std::remove_reference_t<decltype( context )>>( calloc( 1, sizeof( *context ) ) ) ) )
        return E_OUTOFMEMORY;
    context->refs = 1;
    if ( FAILED( hr = QueryApiImpl( CLSID_XPackageImpl, IID_IXPackageImpl, ( void ** )&package ) ) ) goto error;
    hr = ( package )->XPackageEnumeratePackages( XPackageKind::Game, XPackageEnumerationScope::ThisOnly, context,
                                                 store_updates_package );
    ( package )->Release();
    if ( FAILED( hr ) ) goto error;
    if ( !context->package_found )
    {
        hr = HRESULT_FROM_WIN32( ERROR_NOT_SUPPORTED );
        goto error;
    }
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&context->threading ) ) )
        goto error;
    hr = ( context->threading )
             ->XAsyncBegin( async, context, store_updates_identity, "XStoreQueryGameAndDlcPackageUpdatesAsync",
                            store_updates_provider );
    if ( SUCCEEDED( hr ) ) return hr;
    ( context->threading )->Release();
error:
    free( context );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryGameAndDlcPackageUpdatesResultCount( XAsyncBlock *async, UINT32 *count )
{
    IXThreadingImpl *threading;
    SIZE_T size;
    HRESULT hr;
    ( void )0;
    if ( !async || !count ) return E_INVALIDARG;
    *count = 0;
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) return hr;
    hr = ( threading )->XAsyncGetResultSize( async, &size );
    ( threading )->Release();
    if ( SUCCEEDED( hr ) && size ) return E_UNEXPECTED;
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryGameAndDlcPackageUpdatesResult( XAsyncBlock *async, UINT32 count,
                                                                      XStorePackageUpdate *packageUpdates )
{
    IXThreadingImpl *threading;
    HRESULT hr;
    if ( !async || count ) return E_INVALIDARG;
    if ( FAILED( hr = QueryApiImpl( CLSID_XThreadingImpl, IID_IXThreadingImpl, ( void ** )&threading ) ) ) return hr;
    hr = ( threading )->XAsyncGetResult( async, store_updates_identity, 0, NULL, NULL );
    ( threading )->Release();
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreDownloadPackageUpdatesAsync( XStoreContextHandle storeContextHandle,
                                                              const char **packageIdentifiers,
                                                              SIZE_T packageIdentifiersCount, XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreDownloadPackageUpdatesResult( XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreDownloadAndInstallPackageUpdatesAsync( const XStoreContextHandle storeContextHandle,
                                                                        const char **packageIdentifiers,
                                                                        SIZE_T packageIdentifiersCount,
                                                                        XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreDownloadAndInstallPackageUpdatesResult( XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreDownloadAndInstallPackagesAsync( const XStoreContextHandle storeContextHandle,
                                                                  const char **storeIds, SIZE_T storeIdsCount,
                                                                  XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreDownloadAndInstallPackagesResultCount( XAsyncBlock *async, UINT32 *count )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreDownloadAndInstallPackagesResult( XAsyncBlock *async, UINT32 count,
                                                                   char **packageIdentifiers )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreQueryPackageIdentifier( const char *productId, SIZE_T size, char *packageIdentifier )
{
    ( void )0;
    return xpackage_query_identifier( productId, size, packageIdentifier );
}

HRESULT WINAPI XStoreImpl::XStoreRegisterGameLicenseChanged( XStoreContextHandle storeContextHandle,
                                                             XTaskQueueHandle queue, void *context,
                                                             XStoreGameLicenseChangedCallback *callback,
                                                             XTaskQueueRegistrationToken *token )
{
    return game_license_register( storeContextHandle, queue, context, callback, token );
}

BOOLEAN WINAPI XStoreImpl::XStoreUnregisterGameLicenseChanged( XStoreContextHandle storeContextHandle,
                                                               XTaskQueueRegistrationToken token, BOOLEAN wait )
{
    return game_license_unregister( storeContextHandle, token, wait );
}

HRESULT WINAPI XStoreImpl::XStoreRegisterPackageLicenseLost( XStoreLicenseHandle storeLicenseHandle,
                                                             XTaskQueueHandle queue, void *context,
                                                             XStorePackageLicenseLostCallback *callback,
                                                             XTaskQueueRegistrationToken *token )
{
    return package_license_register( storeLicenseHandle, queue, context, callback, token );
}

BOOLEAN WINAPI XStoreImpl::XStoreUnregisterPackageLicenseLost( XStoreLicenseHandle licenseHandle,
                                                               XTaskQueueRegistrationToken token, BOOLEAN wait )
{
    return package_license_unregister( licenseHandle, token, wait );
}

BOOLEAN WINAPI XStoreImpl::XStoreIsAvailabilityPurchasable( const XStoreAvailability availability )
{
    ( void )0;
    return FALSE;
}

HRESULT WINAPI XStoreImpl::XStoreAcquireLicenseForDurablesAsync( const XStoreContextHandle storeContextHandle,
                                                                 const char *productId, XAsyncBlock *async )
{
    return durable_license_begin( storeContextHandle, productId, async );
}

HRESULT WINAPI XStoreImpl::XStoreAcquireLicenseForDurablesResult( XAsyncBlock *async,
                                                                  XStoreLicenseHandle *storeLicenseHandle )
{
    return durable_license_result( async, storeLicenseHandle );
}

HRESULT WINAPI XStoreImpl::XStoreShowAssociatedProductsUIAsync( const XStoreContextHandle storeContextHandle,
                                                                const char *productId, XStoreProductKind productKinds,
                                                                XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowAssociatedProductsUIResult( XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowProductPageUIAsync( const XStoreContextHandle storeContextHandle,
                                                         const char *productId, XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowProductPageUIResult( XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreQueryAssociatedProductsForStoreIdAsync( const XStoreContextHandle storeContextHandle,
                                                                         const char *productId,
                                                                         XStoreProductKind productKinds,
                                                                         UINT32 maxItemsToRetrievePerPage,
                                                                         XAsyncBlock *async )
{
    HRESULT hr = associated_store_begin( storeContextHandle, productId, static_cast<UINT32>( productKinds ),
                                         maxItemsToRetrievePerPage, async );
    NEXUS_STORE_META( 34, hr, 0, NULL );
    return hr;
}

HRESULT WINAPI XStoreImpl::XStoreQueryAssociatedProductsForStoreIdResult( XAsyncBlock *async,
                                                                          XStoreProductQueryHandle *productQueryHandle )
{
    return catalog_result( async, productQueryHandle, &associated_store_identity );
}

HRESULT WINAPI XStoreImpl::XStoreQueryPackageUpdatesAsync( XStoreContextHandle storeContextHandle,
                                                           const char **packageIdentifiers,
                                                           SIZE_T packageIdentifiersCount, XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreQueryPackageUpdatesResultCount( XAsyncBlock *async, UINT32 *count )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreQueryPackageUpdatesResult( XAsyncBlock *async, UINT32 count,
                                                            XStorePackageUpdate *packageUpdates )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowGiftingUIAsync( const XStoreContextHandle storeContextHandle,
                                                     const char *productId, const char *name,
                                                     const char *extendedJsonData, XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

HRESULT WINAPI XStoreImpl::XStoreShowGiftingUIResult( XAsyncBlock *async )
{
    ( void )0;
    return E_NOTIMPL;
}

static std::once_flag storeConfigurationOnce;
static const char *GetStoreProductId()
{
    const auto config = nexus::GetGameConfiguration();
    if ( !config || config->storeId.empty() ) return nullptr;
    std::call_once( storeConfigurationOnce,
                    [config]
                    {
                        char ids[256][13]{};
                        UINT32 count = 0;
                        for ( const auto &id : config->relatedProducts )
                            if ( count < 256 && entitled_id( id.c_str() ) ) memcpy( ids[count++], id.c_str(), 13 );
                        char hint[256 * 13];
                        const auto size = GetEnvironmentVariableA( "NEXUS_RELATED_PRODUCT_IDS", hint, sizeof( hint ) );
                        if ( size && size < sizeof( hint ) ) entitled_merge_hint( ids, &count, hint );
                        memcpy( entitled_related, ids, count * 13 );
                        entitled_related_count = count;
                    } );
    return config->storeId.c_str();
}
IXStoreImpl *GetStoreInterface() noexcept
{
    static XStoreImpl store;
    return &store;
}
