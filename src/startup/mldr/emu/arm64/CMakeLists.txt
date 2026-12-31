# Dynarmic builds with its own compiler settings and needs C++20. Keep its
# dependencies out of the loader, which loads the resulting backend on demand.
set(DYNARMIC_FRONTENDS A64)
set(DYNARMIC_TESTS OFF)
set(DYNARMIC_WARNINGS_AS_ERRORS OFF)
# This option makes the whole code cache writable and not executable during each translation. The CPUs of a process
# share one cache, so another thread that runs translated code meanwhile would fault.
set(DYNARMIC_ENABLE_NO_EXECUTE_SUPPORT OFF)
set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(BUILD_SHARED_LIBS OFF)
# Darling also builds the Mach-O fmt(1) executable, so Dynarmic must not add its
# bundled library under that target name. The headers alone are enough, and unlike
# the host's shared library they can go into the static loader.
add_library(fmt::fmt INTERFACE IMPORTED)
target_include_directories(fmt::fmt INTERFACE "${DYNARMIC_SOURCE_DIR}/externals/fmt/include")
target_compile_definitions(fmt::fmt INTERFACE FMT_HEADER_ONLY=1)
# Keep imported include directories in their native compiler search order.
set(CMAKE_NO_SYSTEM_FROM_IMPORTED ON)
# The top-level CMakeLists.txt removes -DNDEBUG from the optimised build types to keep the
# assertions of Darling's own code. Dynarmic's debug checks are not such assertions: they verify
# every translated block again (VerificationPass, the argument checks of each IR instruction) and
# take a noticeable share of the time spent translating. Optimised builds of the recompiler and of
# the backend that includes its headers leave them out again.
foreach (lang C CXX)
	foreach (config RELEASE RELWITHDEBINFO MINSIZEREL)
		set(_dynarmic_saved_${lang}_${config} "${CMAKE_${lang}_FLAGS_${config}}")
		string(APPEND CMAKE_${lang}_FLAGS_${config} " -DNDEBUG")
	endforeach()
endforeach()
add_subdirectory("${DYNARMIC_SOURCE_DIR}" dynarmic EXCLUDE_FROM_ALL)
foreach (lang C CXX)
	foreach (config RELEASE RELWITHDEBINFO MINSIZEREL)
		set(CMAKE_${lang}_FLAGS_${config} "${_dynarmic_saved_${lang}_${config}}")
	endforeach()
endforeach()

add_library(darling-dynarmic SHARED darling_dynarmic.cpp arm64_shared_cache.cpp)
target_compile_features(darling-dynarmic PRIVATE cxx_std_20)
target_compile_definitions(darling-dynarmic PRIVATE $<$<NOT:$<CONFIG:Debug>>:NDEBUG>)
target_link_libraries(darling-dynarmic PRIVATE dynarmic)
set(backend_exports "${CMAKE_CURRENT_SOURCE_DIR}/darling_dynarmic.map")
# The persistent translation cache only reads files written by the same build: it compares the GNU build ID.
target_link_options(darling-dynarmic PRIVATE "LINKER:--version-script=${backend_exports}" "LINKER:--no-undefined"
	"LINKER:--build-id=sha1")
set_property(TARGET darling-dynarmic APPEND PROPERTY LINK_DEPENDS "${backend_exports}")
install(TARGETS darling-dynarmic DESTINATION libexec/darling/lib)

# The static loader links the same backend in; see resolve_backend in emu_arm64.c.
add_library(darling-dynarmic-linked STATIC darling_dynarmic.cpp arm64_shared_cache.cpp)
target_compile_features(darling-dynarmic-linked PRIVATE cxx_std_20)
target_compile_definitions(darling-dynarmic-linked PRIVATE $<$<NOT:$<CONFIG:Debug>>:NDEBUG>)
target_link_libraries(darling-dynarmic-linked PRIVATE dynarmic)
# Ahead-of-time translations of the arm64 libraries (darling_aot.cpp), made when Darling is installed.
add_executable(darling-aot darling_aot.cpp)
target_compile_features(darling-aot PRIVATE cxx_std_20)
target_include_directories(darling-aot PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}/src/external/dyld/src")
target_link_libraries(darling-aot PRIVATE darling-dynarmic)
# The project skips CMake's rpaths: the tool finds the backend next to it.
target_link_options(darling-aot PRIVATE "-Wl,-rpath,\$ORIGIN")
install(TARGETS darling-aot DESTINATION libexec/darling/lib)

add_executable(mldr_dynarmic_test "${CMAKE_SOURCE_DIR}/tests/mldr/dynarmic.c")
target_include_directories(mldr_dynarmic_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_options(mldr_dynarmic_test PRIVATE -pthread)
target_link_options(mldr_dynarmic_test PRIVATE -pthread)
target_link_libraries(mldr_dynarmic_test PRIVATE darling-dynarmic)
add_test(NAME mldr_dynarmic COMMAND mldr_dynarmic_test)
set_tests_properties(mldr_dynarmic PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:darling-dynarmic>")

add_executable(mldr_dynarmic_simd_test "${CMAKE_SOURCE_DIR}/tests/mldr/dynarmic_simd.c")
target_include_directories(mldr_dynarmic_simd_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(mldr_dynarmic_simd_test PRIVATE darling-dynarmic m)
add_test(NAME mldr_dynarmic_simd COMMAND mldr_dynarmic_simd_test)
set_tests_properties(mldr_dynarmic_simd PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:darling-dynarmic>")

add_executable(mldr_arm64_shared_cache_test "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_shared_cache.c")
target_include_directories(mldr_arm64_shared_cache_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(mldr_arm64_shared_cache_test PRIVATE darling-dynarmic)
add_test(NAME mldr_arm64_shared_cache COMMAND mldr_arm64_shared_cache_test)
set_tests_properties(mldr_arm64_shared_cache PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:darling-dynarmic>")

add_executable(mldr_arm64_vm_test "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_vm.c" emu_arm64_host_syscall.c emu_arm64_vm.c)
target_include_directories(mldr_arm64_vm_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_options(mldr_arm64_vm_test PRIVATE -pthread)
target_link_options(mldr_arm64_vm_test PRIVATE -pthread)
target_link_libraries(mldr_arm64_vm_test PRIVATE atomic)
add_test(NAME mldr_arm64_vm COMMAND mldr_arm64_vm_test)

add_executable(mldr_arm64_image_test "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_image.c" emu_arm64_image.c)
target_include_directories(mldr_arm64_image_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(mldr_arm64_image_test PRIVATE _GNU_SOURCE)
add_test(NAME mldr_arm64_image COMMAND mldr_arm64_image_test)

add_executable(mldr_arm64_layout_test "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_layout.c" emu_arm64_layout.c)
target_include_directories(mldr_arm64_layout_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(mldr_arm64_layout_test PRIVATE _GNU_SOURCE)
add_test(NAME mldr_arm64_layout COMMAND mldr_arm64_layout_test)

add_executable(mldr_arm64_syscall_test "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_syscall.c" emu_arm64_host_syscall.c emu_arm64_syscall.c emu_arm64_vm.c)
target_include_directories(mldr_arm64_syscall_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(mldr_arm64_syscall_test PRIVATE _GNU_SOURCE)
target_compile_options(mldr_arm64_syscall_test PRIVATE -pthread)
target_link_options(mldr_arm64_syscall_test PRIVATE -pthread)
target_link_libraries(mldr_arm64_syscall_test PRIVATE atomic)
add_test(NAME mldr_arm64_syscall COMMAND mldr_arm64_syscall_test)

add_executable(mldr_arm64_host_syscall_test "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_host_syscall.c" emu_arm64_host_syscall.c)
target_include_directories(mldr_arm64_host_syscall_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(mldr_arm64_host_syscall_test PRIVATE _GNU_SOURCE)
target_compile_options(mldr_arm64_host_syscall_test PRIVATE -pthread)
target_link_options(mldr_arm64_host_syscall_test PRIVATE -pthread)
add_test(NAME mldr_arm64_host_syscall COMMAND mldr_arm64_host_syscall_test)

if (DARLING_ARM64_HOST_LIBRARIES)
	add_library(mldr_arm64_hostlib_fixture SHARED "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_hostlib_fixture.c")
	set_target_properties(mldr_arm64_hostlib_fixture PROPERTIES OUTPUT_NAME darling-arm64-hostlib-test SOVERSION 1)
	add_executable(mldr_arm64_hostlib_test "${CMAKE_SOURCE_DIR}/tests/mldr/arm64_hostlib.c"
		emu_arm64_hostlib.c emu_arm64_hostcall.c emu_arm64_sysv.S emu_arm64_host_syscall.c emu_arm64_vm.c ../emu_sysv64_invoke.S)
	target_include_directories(mldr_arm64_hostlib_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/.." ${FFMPEG_INCLUDE_DIR})
	target_compile_options(mldr_arm64_hostlib_test PRIVATE -pthread)
	target_link_options(mldr_arm64_hostlib_test PRIVATE -pthread)
	target_link_libraries(mldr_arm64_hostlib_test PRIVATE dl atomic)
	add_dependencies(mldr_arm64_hostlib_test mldr_arm64_hostlib_fixture)
	add_test(NAME mldr_arm64_hostlib COMMAND mldr_arm64_hostlib_test)
	set_tests_properties(mldr_arm64_hostlib PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:mldr_arm64_hostlib_fixture>")
endif()

# Exercise the simulator's direct memory, tagged pointers, interrupts and fork paths.
add_executable(mldr_dynarmic_shared_test "${CMAKE_SOURCE_DIR}/tests/mldr/dynarmic_shared.c")
target_include_directories(mldr_dynarmic_shared_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(mldr_dynarmic_shared_test PRIVATE darling-dynarmic pthread)
add_test(NAME mldr_dynarmic_shared COMMAND mldr_dynarmic_shared_test)
set_tests_properties(mldr_dynarmic_shared PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:darling-dynarmic>")
