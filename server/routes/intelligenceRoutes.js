const express = require("express");
const {
  autoBlockUser,
  getBlockedUsers,
  getLiveAttacks,
  getNextRiskPredictions,
  getRiskHeatmap
} = require("../controllers/intelligenceController");

const router = express.Router();

router.get("/live-attacks", getLiveAttacks);
router.get("/risk-heatmap", getRiskHeatmap);
router.get("/predictions/next-risk", getNextRiskPredictions);
router.get("/blocked-users", getBlockedUsers);
router.post("/auto-block-user", autoBlockUser);

module.exports = router;
