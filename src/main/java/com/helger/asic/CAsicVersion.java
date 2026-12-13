/*
 * Copyright (C) 2015-2017 difi (www.difi.no)
 * Copyright (C) 2018-2026 Philip Helger (www.helger.com)
 * philip[at]helger[dot]com
 *
 * This Source Code Form is subject to the terms of the
 * Mozilla Public License, v. 2.0.
 * If a copy of the MPL was not distributed
 * with this file, You can obtain one at
 * https://mozilla.org/MPL/2.0/
 */
package com.helger.asic;

import com.helger.annotation.concurrent.Immutable;
import com.helger.base.version.BuildVersionInfo;

/**
 * Contains the version of the ph-asic library.
 *
 * @author Philip Helger
 * @since 4.1.1
 */
@Immutable
public final class CAsicVersion
{
  /** Current version - from properties file */
  public static final String BUILD_VERSION;
  /** Build timestamp - from properties file */
  public static final String BUILD_TIMESTAMP;

  static
  {
    final BuildVersionInfo aInfo = BuildVersionInfo.readFromClassPath (CAsicVersion.class,
                                                                       "ph-asic-version.properties");
    BUILD_VERSION = aInfo.getVersion ();
    BUILD_TIMESTAMP = aInfo.getTimestamp ();
  }

  private CAsicVersion ()
  {}
}
