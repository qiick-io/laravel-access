---
name: qiick-access-add-permission
description: Add a permission to a protected route with Qiick Laravel Access.
---

# Add a permission to a protected route

1. Add the exact permission name to the application's permission vocabulary, seed or sync it using the application's existing role setup, and grant it to the intended roles.
2. In `bootstrap/app.php`, register the product's middleware alias for `\Qiick\Access\Http\Middleware\EnsureUserHasPermissionMiddleware`, or use that class directly with `':'.$permission` on the route. Comma-separated permissions require every named permission.
3. For a FormRequest, use `\Qiick\Access\Http\Concerns\AuthorizesWithPermissionTrait` and call `$this->authorizePermission($permission)` from `authorize()`. Keep the resource boundary checks in the product policy.
4. Test a permitted actor and a denied actor. For a credential route, verify a web super-admin's API credential is still refused when it lacks the requested scope.
