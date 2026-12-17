/* Rate limiting */
  app.enable('trust proxy')
  app.use('/rest/user/reset-password', createRateLimiter({
    keyGenerator ({ headers, ip }) { return headers['Forwarded'] ?? ip }
  }))