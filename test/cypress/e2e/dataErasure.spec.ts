describe('/dataerasure', () => {
  beforeEach(() => {
    cy.login({ email: 'admin', password: 'admin123' })
  })

  describe('challenge "lfr"', () => {
    it('should not read a local file named in the layout parameter', () => {
      cy.request({
        method: 'POST',
        url: '/dataerasure',
        form: true,
        body: { layout: '../package.json' }
      }).then((response) => {
        expect(response.status).to.equal(200)
        expect(response.body).not.to.contain('"dependencies"')
      })
      cy.expectChallengeNotSolved({ challenge: 'Local File Read' })
    })
  })
})
