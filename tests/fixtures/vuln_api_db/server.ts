const api = "http://api.production.acme.io/v1/users";
const cors = { origin: "*" };
const cookie = { httpOnly: false, secure: true, sameSite: "lax" };
const dbUrl = "postgres://postgres:FakeFixturePass99@db.acme.io:5432/app";
const query = `SELECT * FROM users WHERE id = ${userId}`;
app.delete("/api/users/:id", deleteUser);
