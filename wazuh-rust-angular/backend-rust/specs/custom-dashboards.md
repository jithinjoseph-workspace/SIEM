# Custom dashboards

Gap row 4.1 (tender line H5, drag-and-drop dashboards).

A user builds their own dashboards in the console from widgets and arranges them by drag and drop. A dashboard is private to the user who made it. The owner can share it with all users of the same client: shared dashboards can be viewed by every user, and changed only by the owner or a client admin.

- Code: `siem-api/src/dashboards.rs`.
- Console: `ndr-ui/src/pages/siem-ai/dashboards/custom-dashboards.ts`; the page is My Dashboards at `/analyst/dashboards`, in the Overview group of the sidebar.
- Storage: table `siem_dashboards` in the client's database, one JSON document per dashboard.

## API

| Call | What it does |
|---|---|
| `GET /api/v1/dashboards` | The user's own dashboards and the shared ones |
| `PUT /api/v1/dashboards/:id` | Saves a dashboard; the id `new` makes one |
| `DELETE /api/v1/dashboards/:id` | Deletes a dashboard (owner or client admin) |
| `POST /api/v1/dashboards/widget-data` | Takes one widget and returns its points; a number widget also gets the count for the previous period |

## Widgets

| Setting | Values |
|---|---|
| Data | alerts (`siem_alerts`), events (`siem_events`), network events (`ndr_events`) |
| Show | a number with the change from the previous period; a top 10 by one field; a timeline (hourly up to 48 hours, daily above that) |
| Period | 1 hour to 90 days |
| Filter | one field equal to a value; alerts also take a lowest rule level |
| Size | 1 to 4 columns wide, 1 or 2 rows high |

A dashboard holds at most 40 widgets. Every widget refreshes once a minute.

## Choices

- **Fixed field lists, built on the server.** The console never sends SQL. The fields a widget may group or filter on come from a fixed list per source in `dashboards.rs`. The filter value is always bound as a query parameter, never written into the SQL. A test checks that unlisted fields and injection attempts are refused.
- **Widget order is the layout.** The grid wraps, so the order of the widgets plus each widget's width decides where it sits. Angular CDK drag and drop in mixed mode reorders the widgets. The same move and resize actions are also on buttons, for keyboard and screen reader users.
- **Charts are plain HTML.** Bars and timelines are styled `div` elements, with no chart library. Each one stays light, and many fit on one page.
