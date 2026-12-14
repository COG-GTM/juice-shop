describe('/metrics/', () => {
  describe('challenge "exposedMetrics"', () => {
    it('should not expose the /metrics route to anonymous users', () => {
      cy.request({ url: '/metrics', failOnStatusCode: false }).its('status').should('eq', 401)
      cy.expectChallengeNotSolved({ challenge: 'Exposed Metrics' })
    })
  })
})
