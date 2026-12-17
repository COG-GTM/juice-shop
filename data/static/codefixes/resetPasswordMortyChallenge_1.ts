/* Rate limiting */
  app.use('/rest/user/reset-password', createRateLimiter({
    keyGenerator ({ headers, ip }) { return headers['X-Forwarded-For'] ?? ip }
  }))