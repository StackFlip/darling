file(SHA256 "${LOADER}" loader_sha)
file(WRITE "${OUTPUT}" "#define XSIM_STARTUP_LOADER_SHA256 \"${loader_sha}\"\n")
