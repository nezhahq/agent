//go:build !unix

package main

func exitAfterUpdate() {
	prepareForUpdateRestart()
	exitUpdatedProcess(1)
}
