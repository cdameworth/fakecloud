mod helpers;

use fakecloud_conformance_macros::test_action;
use helpers::TestServer;

#[test_action("controltower", "CreateLandingZone", checksum = "06b49c2b")]
#[test_action("controltower", "DeleteLandingZone", checksum = "62f27848")]
#[test_action("controltower", "DisableBaseline", checksum = "37b8f8ea")]
#[test_action("controltower", "DisableControl", checksum = "c8407879")]
#[test_action("controltower", "EnableBaseline", checksum = "927d6c7e")]
#[test_action("controltower", "EnableControl", checksum = "666b5e5b")]
#[test_action("controltower", "GetBaseline", checksum = "1e9a6fc3")]
#[test_action("controltower", "GetBaselineOperation", checksum = "09ffd9eb")]
#[test_action("controltower", "GetControlOperation", checksum = "ba2bf73c")]
#[test_action("controltower", "GetEnabledBaseline", checksum = "ea0d5d14")]
#[test_action("controltower", "GetEnabledControl", checksum = "267f5e0a")]
#[test_action("controltower", "GetLandingZone", checksum = "ef4b716b")]
#[test_action("controltower", "GetLandingZoneOperation", checksum = "deff777d")]
#[test_action("controltower", "ListBaselines", checksum = "4542919f")]
#[test_action("controltower", "ListControlOperations", checksum = "b2055880")]
#[test_action("controltower", "ListEnabledBaselines", checksum = "809177d3")]
#[test_action("controltower", "ListEnabledControls", checksum = "1ec9eb2f")]
#[test_action("controltower", "ListLandingZoneOperations", checksum = "995fe410")]
#[test_action("controltower", "ListLandingZones", checksum = "0f1d817b")]
#[test_action("controltower", "ListTagsForResource", checksum = "22b29b05")]
#[test_action("controltower", "ResetEnabledBaseline", checksum = "1a415071")]
#[test_action("controltower", "ResetEnabledControl", checksum = "975dfb67")]
#[test_action("controltower", "ResetLandingZone", checksum = "86ef0192")]
#[test_action("controltower", "TagResource", checksum = "cdc23300")]
#[test_action("controltower", "UntagResource", checksum = "df754b72")]
#[test_action("controltower", "UpdateEnabledBaseline", checksum = "e697cbbd")]
#[test_action("controltower", "UpdateEnabledControl", checksum = "22550ea9")]
#[test_action("controltower", "UpdateLandingZone", checksum = "3d6fa4a8")]
#[tokio::test]
async fn controltower_probe() {
    let _server = TestServer::start().await;
}
