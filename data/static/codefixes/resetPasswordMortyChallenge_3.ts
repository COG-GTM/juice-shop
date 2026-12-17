/* Rate limiting */
  app.enable('trust proxy')
  app.use('/rest/user/reset-password', createRateLimiter({
    windowMs: 3 * 60 * 1000,
    limit: 10,
    keyGenerator ({ headers, ip }) { return headers['X-Forwarded-For'] ?? ip }
  }))