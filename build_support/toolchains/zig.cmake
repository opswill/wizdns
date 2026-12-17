# Configures static dependency builds through the launchers prepared by zig build deps.

set(ZIG_TARGET "$ENV{ZIG_TARGET}")
if(ZIG_TARGET MATCHES "^x86_64-")
	set(CMAKE_SYSTEM_PROCESSOR x86_64)
elseif(ZIG_TARGET MATCHES "^aarch64-")
	set(CMAKE_SYSTEM_PROCESSOR aarch64)
elseif(ZIG_TARGET MATCHES "^([^-]+)-")
	set(CMAKE_SYSTEM_PROCESSOR "${CMAKE_MATCH_1}")
endif()

if(ZIG_TARGET MATCHES "windows")
	set(CMAKE_SYSTEM_NAME Windows)
	# BoringSSL's win32 headers conflict with wincrypt macros unless NOCRYPT is defined.
	string(APPEND CMAKE_C_FLAGS_INIT " -DNOCRYPT")
	string(APPEND CMAKE_CXX_FLAGS_INIT " -DNOCRYPT")
elseif(ZIG_TARGET MATCHES "macos")
	set(CMAKE_SYSTEM_NAME Darwin)
	# Narrowly suppress Darwin SDK nullability noise during cross-compilation.
	string(APPEND CMAKE_C_FLAGS_INIT " -Wno-nullability-completeness")
	string(APPEND CMAKE_CXX_FLAGS_INIT " -Wno-nullability-completeness")
	if(DEFINED ENV{ZIG_SYSROOT} AND NOT "$ENV{ZIG_SYSROOT}" STREQUAL "")
		get_filename_component(_zig_sysroot "$ENV{ZIG_SYSROOT}" ABSOLUTE)
		set(CMAKE_OSX_SYSROOT "${_zig_sysroot}" CACHE PATH "" FORCE)
	endif()
	if(DEFINED ENV{MACOSX_DEPLOYMENT_TARGET})
		set(CMAKE_OSX_DEPLOYMENT_TARGET "$ENV{MACOSX_DEPLOYMENT_TARGET}")
	endif()

	# Cross-compiling static Darwin archives does not need Apple's install_name_tool,
	# but CMake probes for it during configure.
	if(NOT DEFINED CMAKE_INSTALL_NAME_TOOL OR CMAKE_INSTALL_NAME_TOOL STREQUAL "")
		find_program(_install_name_tool NAMES install_name_tool llvm-install-name-tool)
		if(_install_name_tool)
			set(CMAKE_INSTALL_NAME_TOOL "${_install_name_tool}" CACHE FILEPATH "" FORCE)
		elseif(UNIX AND EXISTS "/usr/bin/true")
			set(CMAKE_INSTALL_NAME_TOOL "/usr/bin/true" CACHE FILEPATH "" FORCE)
		else()
			set(CMAKE_INSTALL_NAME_TOOL "${CMAKE_COMMAND}" CACHE FILEPATH "" FORCE)
		endif()
	endif()
elseif(ZIG_TARGET MATCHES "freebsd")
	set(CMAKE_SYSTEM_NAME FreeBSD)
else()
	set(CMAKE_SYSTEM_NAME Linux)
endif()

# Avoid try_run when cross-compiling.
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

# Normalize native Windows backslashes before CMake persists compiler paths.
string(REPLACE "\\" "/" _zig_tool_dir "$ENV{ZIG_TOOL_DIR}")
set(CMAKE_C_COMPILER "${_zig_tool_dir}/zigcc$ENV{ZIG_TOOL_SUFFIX}")
set(CMAKE_CXX_COMPILER "${_zig_tool_dir}/zigcxx$ENV{ZIG_TOOL_SUFFIX}")
set(CMAKE_ASM_COMPILER "${_zig_tool_dir}/zigcc$ENV{ZIG_TOOL_SUFFIX}")

set(CMAKE_AR "${_zig_tool_dir}/zigar$ENV{ZIG_TOOL_SUFFIX}")
set(CMAKE_RANLIB "${_zig_tool_dir}/zigranlib$ENV{ZIG_TOOL_SUFFIX}")

# Some projects respect these.
set(CMAKE_C_COMPILER_TARGET "$ENV{ZIG_TARGET}")
set(CMAKE_CXX_COMPILER_TARGET "$ENV{ZIG_TARGET}")
