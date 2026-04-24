const dataService = require("../services/dataService");

async function getAlerts(req, res) {
  try {
    const alerts = await dataService.getAlerts(req.query.level || "");
    return res.json(alerts);
  } catch (error) {
    return res.status(500).json({ message: "Unable to load alerts.", error: error.message });
  }
}

module.exports = {
  getAlerts
};
