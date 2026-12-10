package domain

// FollowObjectLibrary is the optional declaration on a policy package that it
// follows one object library. A refreshed source version advances the library;
// each following package is then re-pinned to the new library revision through
// the same preview, compile and publication path as a manual edit. An empty
// value keeps the package pinned to the revision already recorded in its draft.
// The declaration accepts an empty value or one library ID validated like every
// other object-library identity.
func PolicyFollowValid(library string) bool {
	return library == "" || inventoryID(library) && !IsObjectLibraryResourceID(library)
}
