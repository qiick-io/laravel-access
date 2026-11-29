<?php

declare(strict_types=1);

namespace Qiick\Access\Enums;

/**
 * How the current request or job was authenticated.
 *
 * @api
 */
enum ActorKindEnum: string
{
    case WebSession = 'web_session';
    case ApiKey = 'api_key';
    case OAuthGrant = 'oauth_grant';
    case PublicApi = 'public_api';
    case Unattended = 'unattended';
}
