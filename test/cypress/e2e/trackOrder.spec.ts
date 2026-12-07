describe('/#/track-order', () => {
  describe('challenge "reflectedXss"', () => {
    it('Order Id payload should be sanitized before being returned', () => {
      cy.request('/rest/track-order/%3Ciframe%20src%3D%22javascript%3Aalert%28%60xss%60%29%22%3E')
        .then(({ status, body }) => {
          expect(status).to.equal(200)
          expect(JSON.stringify(body.data)).not.to.include('<iframe')
          expect(JSON.stringify(body.data)).not.to.include('javascript:')
        })
    })
  })
})
