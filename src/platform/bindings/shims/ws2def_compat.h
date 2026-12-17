// src/platform/bindings/shims/ws2def_compat.h - Windows ws2def translate-c 兼容 shim
//
// 修复 Zig translate-c 在 Windows 头文件 ws2def.h 上的已知限制。
// ws2def.h 中的 SCOPE_ID 使用 bitfield + 匿名 struct/union，translate-c 会把匿名 struct
// 翻译成 opaque，进而触发“opaque types cannot be embedded in unions”的编译错误。
//
// 本 shim 为 C 头翻译流程提供一个 ABI 兼容但更易翻译的 SCOPE_ID 定义，并通过
// 定义 _WS2DEF_ 阻止后续包含原始 ws2def.h。
//
// 注意：这里的定义仅用于 FFI 头文件解析（Zig 侧）；不影响依赖库本身的编译。

#ifndef WIZDNS_WS2DEF_COMPAT_H
#define WIZDNS_WS2DEF_COMPAT_H

#ifdef _WIN32

// 防止 mingw-w64 的 ws2def.h 重新定义（其内部含 bitfield）。
#ifndef _WS2DEF_
#define _WS2DEF_
#endif

// 仅保留 ngtcp2 等头文件可能用到的最小定义。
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

// bitfield 版本的 SCOPE_ID 在 ABI 上等价于一个 ULONG（同名字段 Value）。
// 这里用一个简单结构体保持大小/对齐一致（避免 translate-c 无法处理 bitfield）。
typedef struct _SCOPE_ID {
  unsigned long Value;
} SCOPE_ID, *PSCOPE_ID;

#endif // _WIN32

#endif // WIZDNS_WS2DEF_COMPAT_H
