/* Approved cryptographic proof input. Runtime policy is separate. */
#include <production_apple_policy.hpp>
namespace Xsim { inline const ApprovedMainVerdict approvedStartupMain{
    "808ddfa7f8e255655ed1d6a0ff8e24ba8c6d602715b3117c3ce2238cb4579592",
    "be058990ce4296e0469bc82a223333cb16651de3a6876594515cb1fc2c3e4d40",
    "c9877c23ce2d88ec5fed75c0b3f892e5b095dcca85850ebfced83d02a600390b",
    "71dbe4d4a1327749342c6d898c61b02e2c5419e0c6ff074d2dd8d16df4430f79",
    "75f2eb56f89cfce4291f8a2f035dd0d5b21e1e122d4444c998b59c32bbe2a2e9",
    134336, 16384, 35776
};
inline const ApplePlatformProof approvedStartupPlatformProof{
    AppleSignerClass::ProductionSoftwareSigning,
    "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024",
    "71dbe4d4a1327749342c6d898c61b02e2c5419e0c6ff074d2dd8d16df4430f79",
    "75f2eb56f89cfce4291f8a2f035dd0d5b21e1e122d4444c998b59c32bbe2a2e9",
    true, true, true, true, true
}; }

/* The arm64 slice of the same file. It has its own signature, verified by version 2 of the
 * offline validator (xsim_catalog/validator.py of xsim) with its arm64 policy. */
namespace Xsim { inline const ApprovedMainVerdict approvedArm64StartupMain{
    "808ddfa7f8e255655ed1d6a0ff8e24ba8c6d602715b3117c3ce2238cb4579592",
    "c9556f6bba8f92a9a6c28e706c6fa373f7cfcf44d97b3388f062081c1fd594a8",
    "45b375e939e21cb1e9bb34babc32726cdbd331e1f5b77beb0c56a59d6986c49e",
    "e4a7954853773900c2f276e2257a760ddbe09f877a458db787620d4e6649c47d",
    "837484c5fdc6c970a675c354a95d0d82fc0b7214351cb1414f9b9e14b45683c5",
    134336, 65536, 68800
};
inline const ApplePlatformProof approvedArm64StartupPlatformProof{
    AppleSignerClass::ProductionSoftwareSigning,
    "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024",
    "e4a7954853773900c2f276e2257a760ddbe09f877a458db787620d4e6649c47d",
    "837484c5fdc6c970a675c354a95d0d82fc0b7214351cb1414f9b9e14b45683c5",
    true, true, true, true, true
}; }

namespace Xsim { inline const ApprovedMainVerdict approvedLsdLoadMain{"c80519c237800dbb3e5c06a19f2c8dcd354cff96799ff1166ebf149d95eb66a1","8ff00c4781ee301b5cdc2ee604241815cdeb9f2ea960e6f7171e783a1e652b79","dae32321afdfb845c17c8aac55b571f07cc4deb0e6138e28503d60edb8de08f3","7d7e4c4950af227d2d9e5b7e43e7d16d6b94adde480cf2d423469f3a4e0995c0","16effeae79cd5e2e40cc2e40a87c7a7ebdbd66696037275459e188a8232dcaec",117504,16384,35456}; }
