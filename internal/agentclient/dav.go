package agentclient

// ManageDavRequest lists, makes, changes or removes a mailbox's calendars
// and address books in Radicale's storage (coco_agent_core::dav). Op is
// list, create, update or delete; Kind (create) is calendar or addressbook;
// ID names the collection, and for create is a new lowercase UUID. On
// update, Name, Description and Color left out stay as they are, and an
// empty Description or Color removes it. It changes no account record, so
// the agent does not consume Generation.
type ManageDavRequest struct {
	Action      string  `json:"Action"` // manage-dav
	Account     string  `json:"Account"`
	Owner       string  `json:"Owner"`
	Email       string  `json:"Email"`
	Op          string  `json:"Op"`
	Kind        string  `json:"Kind,omitempty"`
	ID          string  `json:"Id,omitempty"`
	Name        *string `json:"Name,omitempty"`
	Description *string `json:"Description,omitempty"`
	Color       *string `json:"Color,omitempty"`
	Generation  int64   `json:"Generation"`
}
