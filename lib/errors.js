/**
 * Typed failures shared by the SSH Guard host half.
 *
 * Every rejection carries a stable `code` so the HTTP layer, the tool layer and
 * tests can distinguish malformed configuration from a denied command and from
 * a transport failure without parsing messages.
 */

/** Base class for every expected SSH Guard failure. */
export class GuardError extends Error {
  /**
   * @param {string} code stable machine-readable failure code.
   * @param {string} message operator-facing explanation.
   * @param {{ cause?: unknown }} [options] optional cause for diagnostics.
   */
  constructor(code, message, options) {
    super(message, options)
    this.name = 'GuardError'
    this.code = code
  }
}

/** Configuration supplied by the settings dialog or the Loader row is invalid. */
export class GuardConfigError extends GuardError {
  /**
   * @param {string} message operator-facing explanation.
   * @param {string} [code] specific configuration failure code.
   */
  constructor(message, code = 'invalid-config') {
    super(code, message)
    this.name = 'GuardConfigError'
  }
}

/** A remote operation was refused before it reached the SSH host. */
export class GuardDeniedError extends GuardError {
  /**
   * @param {string} message denial reason shown to the model.
   * @param {string} [code] specific denial code.
   */
  constructor(message, code = 'denied') {
    super(code, message)
    this.name = 'GuardDeniedError'
  }
}

/** Transport or remote execution failed after the policy allowed the operation. */
export class GuardTransportError extends GuardError {
  /**
   * @param {string} message operator-facing explanation.
   * @param {string} [code] specific transport failure code.
   * @param {{ cause?: unknown }} [options] optional cause.
   */
  constructor(message, code = 'ssh-failed', options) {
    super(code, message, options)
    this.name = 'GuardTransportError'
  }
}
