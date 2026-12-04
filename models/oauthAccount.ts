/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import {
  Model,
  type InferAttributes,
  type InferCreationAttributes,
  DataTypes,
  type CreationOptional,
  type Sequelize
} from 'sequelize'

class OAuthAccount extends Model<
InferAttributes<OAuthAccount>,
InferCreationAttributes<OAuthAccount>
> {
  declare id: CreationOptional<number>
  declare UserId: number
  declare provider: string
}

const OAuthAccountModelInit = (sequelize: Sequelize) => {
  OAuthAccount.init(
    {
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      UserId: {
        type: DataTypes.INTEGER,
        unique: true
      },
      provider: {
        type: DataTypes.STRING,
        validate: {
          isIn: [['google']]
        }
      }
    },
    {
      tableName: 'OAuthAccounts',
      sequelize
    }
  )
}

export { OAuthAccount as OAuthAccountModel, OAuthAccountModelInit }
