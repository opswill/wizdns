// src/platform/bindings/translate_c/ngtcp2.h - ngtcp2 translate-c 入口头

#pragma once

#ifdef _WIN32
#include "ws2def_compat.h"
#endif

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
