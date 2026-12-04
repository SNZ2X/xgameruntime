/*
 * Xbox Game runtime Library
 *
 * Written by Weather.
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

#include <initguid.h>
#include "private.h"
#include "System/XSystem.h"
#include "System/XGameSave.h"
#include "System/XPackage.h"
#include "System/XStore.h"
#include "System/XDisplay.h"
#include "System/XError.h"
#include "System/XGameRuntimeFeature.h"
#include "System/XGameUi.h"
#include "System/XGameStreaming.h"
#include "System/XGameProtocol.h"
#include "System/XGameInvite.h"
#include "System/XGameEvent.h"
#include "System/XGameActivation.h"
#include "System/XAppCapture.h"
#include "System/XAccessibility.h"
#include "System/XNetworking.h"
#include "System/XGame.h"
#include "System/PersistentStorage.h"
#include "Runtime/Configuration.h"
#include "Runtime/Shutdown.h"
#include "System/User/Presence.h"
#include <xpersistentlocalstorage.h>
#include "Runtime/StoreDiagnostics.h"

#ifdef __cplusplus
extern "C" {
#endif

static volatile LONG loggerInitialized = FALSE;

BOOL WINAPI DllMain( HINSTANCE hinst, DWORD reason, void *reserved )
{
    if ( !loggerInitialized )
    {
        InitializeLogging();
        loggerInitialized = TRUE;
    }

    TRACE("inst %p, reason %lu, reserved %p.\n", hinst, reason, reserved);

    switch (reason)
    {
        case DLL_PROCESS_ATTACH:
        {
            DisableThreadLibraryCalls(hinst);
            break;
        }
        case DLL_PROCESS_DETACH:
        {
            if (reserved) break;
            break;
        }
    }

    return TRUE;
}

HRESULT WINAPI InitializeApiImplEx2( ULONG gdkVer, ULONG gsVer, char mode, const INITIALIZE_OPTIONS *options )
{
    TRACE( "gdkVer %ld, gsVer %ld, mode %d, options %p.\n", gdkVer, gsVer, mode, options );
    const HRESULT hr = nexus::InitializeGameConfiguration(options);
    NEXUS_STORE_META( 1, hr, 0, nullptr );
    return hr;
}

HRESULT WINAPI InitializeApiImplEx( ULONG gdkVer, ULONG gsVer, char mode )
{
    return InitializeApiImplEx2( gdkVer, gsVer, mode, NULL );
}

HRESULT WINAPI InitializeApiImpl( ULONG gdkVer, ULONG gsVer )
{
    return InitializeApiImplEx2( gdkVer, gsVer, 0, NULL );
}

HRESULT WINAPI QueryApiImpl( REFCLSID clsid, REFIID iid, void **out )
{
    if (!out) return E_POINTER;
    *out = nullptr;
    // ------------ FOR FUTURE REFERENCES ------------
    //
    // Interfaces returned are COM interfaces and inherit IUnknown*
    //
    //  On MSDN, There's no official documentation on the order of these interfaces and functions.
    // However, we can hook a dummy `xgameruntime.dll` into test environments and individually query
    // each class and what signatures they posses. Once we've pass through an empty IUnknown* interface,
    // we can reconstruct the vtable of each class based on what function gets called.
    //
    //  Example: (e349bd1a-fc20-4e40-b99c-4178cc6b409f) corresponds to part of the `ISystem` class and implements
    // these functions in order:
    //
    //  /*** IUnknown methods ***/
    //  IXSystemImpl_QueryInterface,                    (offset 0)
    //  IXSystemImpl_AddRef,                            (offset 8)
    //  IXSystemImpl_Release,                           (offset 16)
    //  /*** IXSystemImpl methods ***/
    //  IXSystemImpl_XSystemGetConsoleId                (offset 24)
    //  IXSystemImpl_XSystemGetXboxLiveSandboxId        (offset 32)
    //  IXSystemImpl_XSystemGetAppSpecificDeviceId      (offset 40)
    //  IXSystemImpl_XSystemHandleTrack                 (offset 48)
    //  IXSystemImpl_XSystemIsHandleValid               (offset 56)
    //  IXSystemImpl_XSystemAllowFullDownloadBandwidth  (offset 64)
    //
    TRACE( "clsid %s, iid %s, out %p.\n", debugstr_guid( &clsid ), debugstr_guid( &iid ), out );

    if ( IsEqualGUID( clsid, CLSID_XThreadingImpl ) )
    {
        return x_threading_impl->QueryInterface( iid, out );
    }

    if ( IsEqualGUID( clsid, CLSID_XGameImpl ) )
        return GetGameInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XNetworkingImpl ) )
        return GetNetworkingInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XAccessibilityImpl ) )
        return GetAccessibilityInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XAppCaptureImpl ) )
        return GetAppCaptureInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XAppCaptureMetadataImpl ) )
        return GetAppCaptureMetadataInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XGameActivationImpl ) )
        return GetGameActivationInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XGameEventImpl ) )
        return GetGameEventInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XGameInviteImpl ) )
        return GetGameInviteInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XGameProtocolImpl ) )
        return GetGameProtocolInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XGameStreamingImpl ) )
    {
        const HRESULT hr = GetGameStreamingInterface()->QueryInterface( iid, out );
        NEXUS_STORE_META( 2, hr, 0, &iid );
        return hr;
    }
    if ( IsEqualGUID( clsid, CLSID_XGameUiImpl ) )
        return GetGameUiInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XGameRuntimeFeatureImpl ) )
        return GetGameRuntimeFeatureInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XDisplayImpl ) )
        return GetDisplayInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XLauncherImpl ) )
        return GetLauncherInterface()->QueryInterface( iid, out );
    if ( IsEqualGUID( clsid, CLSID_XErrorImpl ) )
        return GetErrorInterface()->QueryInterface( iid, out );
    if (IsEqualGUID(clsid, CLSID_XStoreImpl))
        return GetStoreInterface()->QueryInterface(iid,out);
    if ( IsEqualGUID( clsid, CLSID_XPackageImpl ) )
    {
        /* Older GDK clients use the package class GUID in both arguments.
         * Accept that legacy request at the API boundary. */
        const IID &requested = IsEqualGUID( iid, CLSID_XPackageImpl ) ? IID_IXPackageImpl : iid;
        return GetPackageInterface()->QueryInterface( requested, out );
    }
    if (IsEqualGUID(clsid, CLSID_XGameSaveImpl))
        return GetGameSaveInterface()->QueryInterface(iid,out);
    if (IsEqualGUID(clsid, CLSID_XUserImpl))
        return x_user_impl->QueryInterface(iid, out);
    if (IsEqualGUID(clsid, CLSID_XUserDeviceImpl))
        return x_user_device_impl->QueryInterface(iid, out);
    if (IsEqualGUID(clsid, CLSID_XPersistentLocalStorageImpl))
        return nexus::GetPersistentStorageInterface()->QueryInterface(iid, out);
    if (IsEqualGUID(clsid, CLSID_XSystemImpl))
        return nexus::GetSystemInterface()->QueryInterface(iid, out);
    if (IsEqualGUID(clsid, CLSID_XSystemAnalyticsImpl))
        return nexus::GetSystemAnalyticsInterface()->QueryInterface(iid, out);

    FIXME( "%s not implemented, returning E_NOINTERFACE.\n", debugstr_guid( &clsid ) );
    return REGDB_E_CLASSNOTREG;
}

HRESULT WINAPI NexusRegisterCloudShutdown(nexus::CloudShutdownCallback callback,void *context)
{
    return nexus::RegisterCloudShutdown(callback,context);
}

HRESULT WINAPI UninitializeApiImpl()
{
    nexus::presence::Stop();
    /* Explicit process shutdown is the only place that retires the persistent
     * save sessions and joins their background workers. Not DllMain. A live
     * handle or in-flight first open returns E_PENDING without freeing it; the
     * registered provider callback and its error still run unchanged. */
    HRESULT saves = nexus::DrainGameSaveSessions();
    if ( FAILED( saves ) )
    {
        HRESULT cloud = nexus::DrainCloudShutdown();
        return FAILED( cloud ) ? cloud : saves;
    }
    return nexus::DrainCloudShutdown();
}

HRESULT WINAPI XErrorReport( HRESULT status, LPCSTR message )
{
    TRACE("stub!\n");
    return E_NOTIMPL;
}

#ifdef __cplusplus
}
#endif
