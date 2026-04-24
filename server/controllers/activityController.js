const dataService = require("../services/dataService");

async function getActivities(req, res) {
  try {
    const activities = await dataService.getActivities({
      search: req.query.search || "",
      device: req.query.device || ""
    });

    return res.json(activities);
  } catch (error) {
    return res.status(500).json({ message: "Unable to load activities.", error: error.message });
  }
}

module.exports = {
  getActivities
};
