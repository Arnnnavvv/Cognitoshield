const express = require("express");
const { detectThreat, mlDetect, streamDetections } = require("../controllers/detectController");

const router = express.Router();

router.post("/detect-threat", detectThreat);
router.post("/ml-detect", mlDetect);
router.get("/ml-detect-stream", streamDetections);

module.exports = router;
