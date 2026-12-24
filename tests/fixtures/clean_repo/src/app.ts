const localUrl = "http://localhost:3000/health";
const prodUrl = "https://api.acme.io/v1/health";
const cookie = { httpOnly: true, secure: true, sameSite: "lax" };
const query = "SELECT id FROM users WHERE id = $1";
