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

namespace Xsim { inline const ApprovedMainVerdict approvedLsdLoadMain{"c80519c237800dbb3e5c06a19f2c8dcd354cff96799ff1166ebf149d95eb66a1","8ff00c4781ee301b5cdc2ee604241815cdeb9f2ea960e6f7171e783a1e652b79","dae32321afdfb845c17c8aac55b571f07cc4deb0e6138e28503d60edb8de08f3","7d7e4c4950af227d2d9e5b7e43e7d16d6b94adde480cf2d423469f3a4e0995c0","16effeae79cd5e2e40cc2e40a87c7a7ebdbd66696037275459e188a8232dcaec",117504,16384,35456}; }
