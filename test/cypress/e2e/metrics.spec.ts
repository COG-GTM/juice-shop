describe('/metrics/', () => {
  it('denies anonymous access to the /metrics route', () => {
    cy.request({ url: '/metrics', failOnStatusCode: false }).its('status').should('be.oneOf', [401, 404])
  })
})
