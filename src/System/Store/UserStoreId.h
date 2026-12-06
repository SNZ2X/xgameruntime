// SPDX-License-Identifier: LGPL-2.1-or-later
#pragma once
#include <windows.h>
HRESULT xodus_user_store_id_body( const char *, const char *, const char *, char ** );
HRESULT xodus_user_store_id_xml( const char *, SIZE_T, char ** );
HRESULT xodus_user_store_id_xml( const char *, SIZE_T, char **, LONG *, ULONGLONG );
