const {
  parseBasicAuth,
  verifyAdminCredentials,
  verifyToken
} = require("../services/securityService");

function requireAuth(req, res, next) {
  const authorization = req.headers.authorization || "";

  if (authorization.startsWith("Bearer ")) {
    const token = authorization.slice(7);
    const payload = verifyToken(token);

    if (payload) {
      req.user = payload;
      return next();
    }
  }

  const credentials = parseBasicAuth(authorization);

  if (credentials && verifyAdminCredentials(credentials.username, credentials.password)) {
    req.user = {
      id: 0,
      name: "Security Admin",
      email: `${credentials.username}@local.admin`
    };
    return next();
  }

  return res.status(401).json({
    message: "Authentication required. Use a login token or configured basic auth credentials."
  });
}

module.exports = {
  requireAuth
};
