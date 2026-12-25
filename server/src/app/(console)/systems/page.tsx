import { redirect } from 'next/navigation';

// Projects are now shown inline under each host (the host tree on /findings). The separate list is gone.
export default function SystemsPage() {
  redirect('/findings');
}
