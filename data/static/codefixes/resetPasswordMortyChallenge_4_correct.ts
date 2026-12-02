/* Rate limiting */
  app.set('trust proxy', config.get<number>('server.trustedProxies'))
  app.use('/rest/user/reset-password', rateLimiting.perIp(), rateLimiting.perAccount(rateLimiting.accountByEmail))