import { MyPermissionsView } from "@/components/permissions/my-permissions-view"

// Every authenticated user, any role: the dashboard layout already redirects a
// session-less caller to /login. Data is the caller's own chain only (see the view).
export default function MyPermissionsPage() {
  return <MyPermissionsView />
}
