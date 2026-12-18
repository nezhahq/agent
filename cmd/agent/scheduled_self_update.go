package main

func checkScheduledSelfUpdate(update func(updateConfigTuple, bool) bool) bool {
	// Dashboard config pushes do not restart the scheduler. Read the switch
	// and mirror from the same live snapshot before starting each check.
	config := loadRuntimeConfig()
	if config.DisableAutoUpdate {
		return false
	}
	return update(updateConfigTupleFrom(config), true)
}
