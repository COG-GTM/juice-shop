describe('/dataerasure', () => {
  beforeEach(() => {
    cy.login({ email: 'admin', password: 'admin123' })
  })

  describe('challenge "lfr"', () => {
    it('should not be possible to perform local file read attack using the browser', () => {
      cy.window().then(async () => {
        const response = await fetch(`${Cypress.config('baseUrl')}/dataerasure`, {
          method: 'POST',
          cache: 'no-cache',
          headers: {
            'Content-type': 'application/x-www-form-urlencoded',
            Origin: `${Cypress.config('baseUrl')}/`,
            Cookie: `token=${localStorage.getItem('token')}`
          },
          body: 'layout=../package.json'
        })
        const text = await response.text()
        expect(text).to.contain('Sorry to see you leave!')
        expect(text).not.to.contain('"name": "juice-shop"')
      })
    })
  })
})
