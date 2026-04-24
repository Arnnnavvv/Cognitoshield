const dataService = require("../services/dataService");

async function getUsers(req, res) {
  try {
    const users = await dataService.getUsers(req.query.search || "");
    return res.json(users);
  } catch (error) {
    return res.status(500).json({ message: "Unable to load users.", error: error.message });
  }
}

module.exports = {
  getUsers
};
