describe('/b2b/v2/order', () => {
  const payloads = {
    'infinite loop': '(function dos() { while(true); })()',
    'recursive regular expression': "/((a+)+)b/.test('aaaaaaaaaaaaaaaaaaaaaaaaaaaaa')"
  }

  for (const [name, orderLinesData] of Object.entries(payloads)) {
    it(`should reject a non-JSON ${name} payload instead of evaluating it`, () => {
      cy.login({ email: 'admin', password: 'admin123' })
      cy.window().then((win) => {
        cy.request({
          method: 'POST',
          url: '/b2b/v2/orders/',
          headers: { Authorization: `Bearer ${win.localStorage.getItem('token')}` },
          body: { orderLinesData },
          failOnStatusCode: false
        }).its('status').should('eq', 400)
      })
    })
  }
})
