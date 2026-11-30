/* Rate limiting */
  app.use('/rest/user/reset-password', rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 100,
    keyGenerator ({ socket, body }) { return `${socket.remoteAddress}|${String(body?.email ?? '').trim().toLowerCase()}` }
  }))