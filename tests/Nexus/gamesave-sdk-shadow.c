/* SPDX-License-Identifier: MIT */
#include <windows.h>

/* A native replacement without the XGameRuntime API. Test fixture only. */
__declspec(dllexport) BOOL NexusSaveSdkShadowFixture(void)
{
    return TRUE;
}
