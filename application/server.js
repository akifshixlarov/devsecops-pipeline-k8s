const express = require('express');
// CSRF middleware is not applicable for stateless JSON REST APIs (csurf is deprecated in npm).
// nosemgrep: javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage
const app = express();
app.disable('x-powered-by');
const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';

app.use(express.json({ limit: '10kb' }));

app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok', service: 'starter-application' });
});

if (require.main === module) {
  app.listen(PORT, HOST, () => {
    console.log(`Starter application listening on ${HOST}:${PORT}`);
  });
}

module.exports = app;
