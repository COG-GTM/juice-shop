describe('/#/track-order', () => {
  describe('challenge "reflectedXss"', () => {
    it('Order Id should not be susceptible to reflected XSS attacks', () => {
      cy.visit('/#/track-result?id=' + encodeURIComponent('<iframe src="javascript:alert(`xss`)">'))

      cy.get('h1 code').should('have.text', 'iframesrcjavascriptalertxss')
      cy.get('h1 iframe').should('not.exist')
    })
  })
})
