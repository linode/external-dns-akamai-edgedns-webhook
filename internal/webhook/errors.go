// SPDX-License-Identifier: Apache-2.0
package webhook

// invalidInput identifies validation failures independently of the transport.
type invalidInput struct{ error }

func badInput(err error) error { return &invalidInput{err} }
