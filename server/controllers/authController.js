const dataService = require("../services/dataService");
const { createToken } = require("../services/securityService");

async function login(req, res) {
  try {
    const { email, password } = req.body;

    console.log("Login request:", email); // debug

    const user = await dataService.login(email, password);

    if (!user) {
      return res.status(401).json({
        message: "Invalid email or password"
      });
    }

    const token = createToken(user);

    return res.json({
      message: "Login successful",
      token,
      user
    });

  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      message: "Server error"
    });
  }
}

module.exports = { login };
