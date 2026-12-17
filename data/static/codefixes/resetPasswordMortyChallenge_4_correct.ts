/* Rate limiting */
  app.use('/rest/user/reset-password', createRateLimiter())