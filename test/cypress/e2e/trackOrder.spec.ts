describe('/#/track-order', () => {
  it('should render an HTML payload in the order id as text', () => {
    cy.visit('/#/track-result?id=<iframe src="javascript:alert(`xss`)">')
    cy.get('h1 code').should('have.text', 'iframesrcjavascriptalertxss')
    cy.get('h1 iframe').should('not.exist')
  })
})
