// Avoid anonymous bitfields in ws2def.h during translate-c only.

#ifndef WIZDNS_WS2DEF_COMPAT_H
#define WIZDNS_WS2DEF_COMPAT_H

#ifdef _WIN32

#ifndef _WS2DEF_
#define _WS2DEF_
#endif

typedef enum _SCOPE_LEVEL {
  ScopeLevelInterface = 1,
  ScopeLevelLink = 2,
  ScopeLevelSubnet = 3,
  ScopeLevelAdmin = 4,
  ScopeLevelSite = 5,
  ScopeLevelOrganization = 8,
  ScopeLevelGlobal = 14,
  ScopeLevelCount = 16
} SCOPE_LEVEL;

// Preserve the size and alignment of the native ULONG union.
typedef struct _SCOPE_ID {
  unsigned long Value;
} SCOPE_ID, *PSCOPE_ID;

#endif // _WIN32

#endif // WIZDNS_WS2DEF_COMPAT_H
